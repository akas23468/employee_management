"""
================================================================
 OnlyTech Pvt. Ltd. — Employee & Admin Portal
 Complete Backend — ALL PYTHON CODE IN ONE FILE (app.py)
================================================================
 Stack : Flask + Supabase (PostgreSQL) + smtplib (OTP email)
 Auth  : Session-based, bcrypt password hashing
 Run   : python app.py   (default: http://127.0.0.1:5000)

 BEFORE RUNNING:
   1. Create a Supabase project -> run schema.sql in the SQL Editor.
   2. Get these from Supabase Dashboard -> Project Settings -> API:
        - Project URL              -> SUPABASE_URL
        - service_role secret key  -> SUPABASE_KEY  (NOT the anon key!)
      The service_role key is required because it's used server-side
      and bypasses Row Level Security. NEVER expose it in frontend JS.
   3. Set environment variables (or edit Config below directly):
        SUPABASE_URL, SUPABASE_KEY, SECRET_KEY, MAIL_USERNAME, MAIL_PASSWORD

 FIX NOTE (admin login "Invalid Admin ID or password"):
   The old schema.sql inserted a hardcoded placeholder bcrypt hash for
   ADM001 that does NOT correspond to "admin123" (bcrypt hashes embed a
   random salt generated at hash-time, so you cannot hardcode one in
   raw SQL and expect it to verify against a known plaintext password).
   seed_default_admin() below now VERIFIES the existing hash on every
   startup and re-hashes/repairs it automatically if it doesn't match
   Config.DEFAULT_ADMIN_PASSWORD, so this can never silently get stuck
   again.
================================================================
"""

import os
import re
import random
import string
import smtplib
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from functools import wraps

import bcrypt
from flask import Flask, request, jsonify, session, render_template
from flask_cors import CORS
from supabase import create_client, Client
from dotenv import load_dotenv

# Load variables from a local .env file (SUPABASE_URL, SUPABASE_KEY, etc.)
# into os.environ so Config below can read them.
load_dotenv()


# ================================================================
# CONFIG
# ================================================================
class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "onlytech-super-secret-change-this")

    # Supabase
    SUPABASE_URL = os.environ.get("SUPABASE_URL", "https://YOUR-PROJECT-REF.supabase.co")
    SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "YOUR-SERVICE-ROLE-KEY")

    # Mail (Gmail SMTP example — use an App Password, not your real password)
    MAIL_SERVER = os.environ.get("MAIL_SERVER", "smtp.gmail.com")
    MAIL_PORT = int(os.environ.get("MAIL_PORT", 587))
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "your_email@gmail.com")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "your_app_password")
    MAIL_FROM_NAME = "OnlyTech Pvt. Ltd."

    # Admin fixed credentials (seeded into DB on first run)
    DEFAULT_ADMIN_ID = "ADM001"
    DEFAULT_ADMIN_PASSWORD = "admin123"

    OTP_EXPIRY_MINUTES = 5


# ================================================================
# APP INIT
# ================================================================
app = Flask(__name__)
app.config.from_object(Config)
app.secret_key = Config.SECRET_KEY
CORS(app, supports_credentials=True)

# ================================================================
# SUPABASE CLIENT
# ================================================================
supabase: Client = create_client(Config.SUPABASE_URL, Config.SUPABASE_KEY)


def seed_default_admin():
    """
    Create the default admin row if it doesn't exist.

    SELF-HEALING: if the row already exists (e.g. from an old schema.sql
    that inserted a placeholder hash, or any other manual edit), verify
    that its password hash actually matches DEFAULT_ADMIN_PASSWORD. If it
    doesn't, repair it in place. This guarantees admin login can never
    get stuck on a stale/incorrect hash again.
    """
    existing = supabase.table("admins").select("*").eq("admin_id", Config.DEFAULT_ADMIN_ID).execute()

    if not existing.data:
        hashed = hash_password(Config.DEFAULT_ADMIN_PASSWORD)
        supabase.table("admins").insert({
            "admin_id": Config.DEFAULT_ADMIN_ID,
            "password": hashed,
            "name": "System Administrator"
        }).execute()
        print(f"[SEED] Default admin created -> {Config.DEFAULT_ADMIN_ID}")
        return

    current_hash = existing.data[0].get("password", "")
    if not check_password(Config.DEFAULT_ADMIN_PASSWORD, current_hash):
        new_hash = hash_password(Config.DEFAULT_ADMIN_PASSWORD)
        supabase.table("admins").update({"password": new_hash}).eq(
            "admin_id", Config.DEFAULT_ADMIN_ID
        ).execute()
        print(f"[SEED] Default admin password hash was stale/invalid — repaired -> {Config.DEFAULT_ADMIN_ID}")
    else:
        print(f"[SEED] Default admin already exists and verifies correctly -> {Config.DEFAULT_ADMIN_ID}")


# ================================================================
# UTILITIES — Password hashing
# ================================================================
def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def check_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


# ================================================================
# UTILITIES — OTP generator
# ================================================================
def generate_otp(length: int = 6) -> str:
    """Generate a random numeric OTP using Python's random module."""
    return "".join(random.choices(string.digits, k=length))


def save_otp(email: str, otp: str):
    expiry_time = datetime.now(timezone.utc) + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)

    # Remove old OTPs for this email first
    supabase.table("otps").delete().eq("email", email).execute()

    supabase.table("otps").insert({
        "email": email,
        "otp": otp,
        "expiry_time": expiry_time.isoformat(),
        "verified": False
    }).execute()


def is_otp_valid(email: str, otp: str) -> bool:
    res = supabase.table("otps").select("*").eq("email", email).eq("otp", otp).execute()
    if not res.data:
        return False

    record = res.data[0]
    expiry = datetime.fromisoformat(record["expiry_time"].replace("Z", "+00:00"))
    if datetime.now(timezone.utc) > expiry:
        return False
    return True


def mark_otp_verified(email: str, otp: str):
    supabase.table("otps").update({"verified": True}).eq("email", email).eq("otp", otp).execute()


def is_email_otp_verified(email: str) -> bool:
    res = supabase.table("otps").select("*").eq("email", email).eq("verified", True).execute()
    return bool(res.data)


def clear_otps(email: str):
    supabase.table("otps").delete().eq("email", email).execute()


# ================================================================
# UTILITIES — Mail sender
# ================================================================
def send_otp_email(to_email: str, otp: str) -> bool:
    """
    Sends OTP via smtplib. If mail credentials are not configured
    (placeholder values), falls back to console logging so the app
    still works in local/demo mode without crashing.
    """
    subject = "OnlyTech — Your Password Reset OTP"
    body = f"""
    Hello,

    Your OTP for resetting your OnlyTech account password is:

        {otp}

    This OTP is valid for {Config.OTP_EXPIRY_MINUTES} minutes.
    If you did not request this, please ignore this email.

    — OnlyTech Pvt. Ltd.
    """

    if Config.MAIL_USERNAME == "your_email@gmail.com":
        # DEMO MODE — no real SMTP configured
        print(f"\n[DEMO MAIL] OTP for {to_email}: {otp}\n")
        return True

    try:
        msg = MIMEMultipart()
        msg["From"] = f"{Config.MAIL_FROM_NAME} <{Config.MAIL_USERNAME}>"
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))

        server = smtplib.SMTP(Config.MAIL_SERVER, Config.MAIL_PORT)
        server.starttls()
        server.login(Config.MAIL_USERNAME, Config.MAIL_PASSWORD)
        server.sendmail(Config.MAIL_USERNAME, to_email, msg.as_string())
        server.quit()
        return True
    except Exception as e:
        print(f"[MAIL ERROR] {e}")
        return False


# ================================================================
# UTILITIES — Validation helpers
# ================================================================
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def is_valid_email(email: str) -> bool:
    return bool(EMAIL_REGEX.match(email or ""))


def serialize_employee(row: dict) -> dict:
    """Convert a Supabase employees row into a JSON-safe dict (never expose password)."""
    if not row:
        return None
    return {
        "id": row.get("id"),
        "employeeId": row.get("employee_id"),
        "name": row.get("name"),
        "email": row.get("email"),
        "department": row.get("department"),
        "designation": row.get("designation"),
        "role": row.get("role"),
        "status": row.get("status", "active"),
        "createdAt": row.get("created_at"),
        "faceEnabled": row.get("face_enabled", False),
        "registeredImages": row.get("registered_images", 0),
    }


def get_employee_by_id(employee_id: str):
    res = supabase.table("employees").select("*").eq("employee_id", employee_id).execute()
    return res.data[0] if res.data else None


def get_employee_by_email(email: str):
    res = supabase.table("employees").select("*").eq("email", email).execute()
    return res.data[0] if res.data else None


def get_admin_by_id(admin_id: str):
    res = supabase.table("admins").select("*").eq("admin_id", admin_id).execute()
    return res.data[0] if res.data else None


# ================================================================
# AUTH DECORATORS
# ================================================================
def login_required(role=None):
    """role = 'employee' or 'admin' or None (any logged-in user)"""
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if "user_type" not in session:
                return jsonify({"success": False, "message": "Not authenticated. Please log in."}), 401
            if role and session.get("user_type") != role:
                return jsonify({"success": False, "message": "Access denied."}), 403
            return f(*args, **kwargs)
        return wrapper
    return decorator


# ================================================================
# ROUTES — PAGES
# ================================================================
@app.route("/")
def landing_page():
    return render_template("index.html")


# ================================================================
# ROUTES — EMPLOYEE SIGNUP
# ================================================================
@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json(silent=True) or {}

    employee_id = (data.get("employeeId") or "").strip()
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    department = (data.get("department") or "").strip()
    designation = (data.get("designation") or "").strip()
    role = (data.get("role") or "").strip()
    password = data.get("password") or ""
    confirm_password = data.get("confirmPassword") or ""

    if not all([employee_id, name, email, department, designation, role, password, confirm_password]):
        return jsonify({"success": False, "message": "All fields are required."}), 400

    if not is_valid_email(email):
        return jsonify({"success": False, "message": "Please enter a valid email address."}), 400

    if password != confirm_password:
        return jsonify({"success": False, "message": "Passwords do not match."}), 400

    if len(password) < 8:
        return jsonify({"success": False, "message": "Password must be at least 8 characters."}), 400

    if get_employee_by_id(employee_id):
        return jsonify({"success": False, "message": "Employee ID already exists."}), 409

    if get_employee_by_email(email):
        return jsonify({"success": False, "message": "Email already registered."}), 409

    employee_row = {
        "employee_id": employee_id,
        "name": name,
        "email": email,
        "department": department,
        "designation": designation,
        "role": role,
        "password": hash_password(password),   # ALWAYS store the bcrypt hash, never plaintext
        "status": "active",
        "face_embedding": [],
        "registered_images": 0,
        "face_enabled": False,
    }

    try:
        supabase.table("employees").insert(employee_row).execute()
    except Exception as e:
        return jsonify({"success": False, "message": f"Could not create account: {e}"}), 500

    # Welcome notification
    supabase.table("notifications").insert({
        "employee_id": employee_id,
        "title": "Welcome to OnlyTech!",
        "description": "Your account has been successfully created. Explore your dashboard to get started.",
        "type": "welcome",
        "read": False
    }).execute()

    return jsonify({"success": True, "message": "Account created successfully. Please log in."}), 201


# ================================================================
# ROUTES — EMPLOYEE LOGIN
# ================================================================
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    employee_id = (data.get("employeeId") or "").strip()
    password = data.get("password") or ""

    if not employee_id or not password:
        return jsonify({"success": False, "message": "Employee ID and password are required."}), 400

    user = get_employee_by_id(employee_id)
    if not user or not check_password(password, user["password"]):
        return jsonify({"success": False, "message": "Invalid Employee ID or password."}), 401

    if user.get("status") == "inactive":
        return jsonify({"success": False, "message": "Your account has been deactivated. Contact HR."}), 403

    session["user_type"] = "employee"
    session["employeeId"] = user["employee_id"]
    session["email"] = user["email"]

    return jsonify({
        "success": True,
        "message": "Login successful.",
        "user": serialize_employee(user)
    }), 200


# ================================================================
# ROUTES — ADMIN LOGIN
# ================================================================
@app.route("/admin-login", methods=["POST"])
def admin_login():
    data = request.get_json(silent=True) or {}
    admin_id = (data.get("adminId") or "").strip()
    password = data.get("password") or ""

    if not admin_id or not password:
        return jsonify({"success": False, "message": "Admin ID and password are required."}), 400

    admin = get_admin_by_id(admin_id)
    if not admin or not check_password(password, admin["password"]):
        return jsonify({"success": False, "message": "Invalid Admin ID or password."}), 401

    session["user_type"] = "admin"
    session["adminId"] = admin["admin_id"]

    return jsonify({
        "success": True,
        "message": "Admin login successful.",
        "admin": {"adminId": admin["admin_id"], "name": admin.get("name", "Administrator")}
    }), 200


# ================================================================
# ROUTES — FORGOT PASSWORD -> SEND OTP
# ================================================================
@app.route("/send-otp", methods=["POST"])
def send_otp():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()

    if not email or not is_valid_email(email):
        return jsonify({"success": False, "message": "Please provide a valid email address."}), 400

    user = get_employee_by_email(email)
    if not user:
        return jsonify({"success": False, "message": "No account found with this email."}), 404

    otp = generate_otp(6)
    save_otp(email, otp)

    sent = send_otp_email(email, otp)
    if not sent:
        return jsonify({"success": False, "message": "Failed to send OTP email. Try again later."}), 500

    return jsonify({"success": True, "message": f"OTP sent to {email}."}), 200


# ================================================================
# ROUTES — VERIFY OTP
# ================================================================
@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    otp = (data.get("otp") or "").strip()

    if not email or not otp:
        return jsonify({"success": False, "message": "Email and OTP are required."}), 400

    if not is_otp_valid(email, otp):
        return jsonify({"success": False, "message": "Invalid or expired OTP."}), 400

    mark_otp_verified(email, otp)
    return jsonify({"success": True, "message": "OTP verified successfully."}), 200


# ================================================================
# ROUTES — RESET PASSWORD
# ================================================================
@app.route("/reset-password", methods=["POST"])
def reset_password():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    new_password = data.get("password") or ""

    if not email or not new_password:
        return jsonify({"success": False, "message": "Email and new password are required."}), 400

    if len(new_password) < 8:
        return jsonify({"success": False, "message": "Password must be at least 8 characters."}), 400

    if not is_email_otp_verified(email):
        return jsonify({"success": False, "message": "Please verify OTP before resetting password."}), 403

    user = get_employee_by_email(email)
    if not user:
        return jsonify({"success": False, "message": "No account found with this email."}), 404

    supabase.table("employees").update(
        {"password": hash_password(new_password)}   # ALWAYS re-hash, never store plaintext
    ).eq("email", email).execute()

    clear_otps(email)

    return jsonify({"success": True, "message": "Password reset successfully. Please log in."}), 200


# ================================================================
# ROUTES — EMPLOYEE DASHBOARD (data API)
# ================================================================
@app.route("/employee-dashboard", methods=["GET"])
@login_required(role="employee")
def employee_dashboard():
    employee_id = session.get("employeeId")
    user = get_employee_by_id(employee_id)
    if not user:
        return jsonify({"success": False, "message": "Employee not found."}), 404

    notifications = supabase.table("notifications") \
        .select("*").eq("employee_id", employee_id) \
        .order("created_at", desc=True).limit(20).execute().data

    maintenance = supabase.table("maintenance_requests") \
        .select("*").eq("employee_id", employee_id) \
        .order("created_at", desc=True).execute().data

    documents = supabase.table("documents") \
        .select("*").eq("employee_id", employee_id) \
        .order("uploaded_at", desc=True).execute().data

    return jsonify({
        "success": True,
        "user": serialize_employee(user),
        "notifications": notifications,
        "maintenance": maintenance,
        "documents": documents
    }), 200


# ================================================================
# ROUTES — ADMIN DASHBOARD (data API)
# ================================================================
@app.route("/admin-dashboard", methods=["GET"])
@login_required(role="admin")
def admin_dashboard():
    all_employees = supabase.table("employees").select("*").execute().data
    total_employees = len(all_employees)
    active_employees = len([e for e in all_employees if e.get("status") == "active"])
    inactive_employees = total_employees - active_employees

    dept_counts = {}
    for e in all_employees:
        dept = e.get("department", "Unknown")
        dept_counts[dept] = dept_counts.get(dept, 0) + 1

    recent_employees = sorted(
        all_employees, key=lambda e: e.get("created_at", ""), reverse=True
    )[:10]
    recent_employees = [serialize_employee(e) for e in recent_employees]

    total_documents = len(supabase.table("documents").select("id").execute().data)
    pending_maintenance = len(
        supabase.table("maintenance_requests").select("id").eq("status", "pending").execute().data
    )

    return jsonify({
        "success": True,
        "stats": {
            "totalEmployees": total_employees,
            "activeEmployees": active_employees,
            "inactiveEmployees": inactive_employees,
            "departmentCounts": dept_counts,
            "totalDocuments": total_documents,
            "pendingMaintenance": pending_maintenance,
        },
        "recentEmployees": recent_employees
    }), 200


# ----------------------------------------------------------------
# ADMIN — Add Employee
# ----------------------------------------------------------------
@app.route("/admin/add-employee", methods=["POST"])
@login_required(role="admin")
def admin_add_employee():
    data = request.get_json(silent=True) or {}

    required = ["employeeId", "name", "email", "department", "designation", "role", "password"]
    if not all(data.get(f) for f in required):
        return jsonify({"success": False, "message": "All fields are required."}), 400

    if get_employee_by_id(data["employeeId"]):
        return jsonify({"success": False, "message": "Employee ID already exists."}), 409

    employee_row = {
        "employee_id": data["employeeId"].strip(),
        "name": data["name"].strip(),
        "email": data["email"].strip().lower(),
        "department": data["department"].strip(),
        "designation": data["designation"].strip(),
        "role": data["role"].strip(),
        "password": hash_password(data["password"]),   # ALWAYS hashed
        "status": "active",
        "face_embedding": [],
        "registered_images": 0,
        "face_enabled": False,
    }
    supabase.table("employees").insert(employee_row).execute()
    return jsonify({"success": True, "message": "Employee added successfully."}), 201


# ----------------------------------------------------------------
# ADMIN — Manage / List Employees
# ----------------------------------------------------------------
@app.route("/admin/employees", methods=["GET"])
@login_required(role="admin")
def admin_list_employees():
    employees = supabase.table("employees").select("*").order("created_at", desc=True).execute().data
    return jsonify({"success": True, "employees": [serialize_employee(e) for e in employees]}), 200


# ----------------------------------------------------------------
# ADMIN — View Single Employee
# ----------------------------------------------------------------
@app.route("/admin/employees/<employee_id>", methods=["GET"])
@login_required(role="admin")
def admin_view_employee(employee_id):
    user = get_employee_by_id(employee_id)
    if not user:
        return jsonify({"success": False, "message": "Employee not found."}), 404
    return jsonify({"success": True, "employee": serialize_employee(user)}), 200


# ----------------------------------------------------------------
# ADMIN — Update Employee Status
# ----------------------------------------------------------------
@app.route("/admin/employees/<employee_id>/status", methods=["POST"])
@login_required(role="admin")
def admin_update_employee_status(employee_id):
    data = request.get_json(silent=True) or {}
    new_status = data.get("status")
    if new_status not in ("active", "inactive"):
        return jsonify({"success": False, "message": "Invalid status."}), 400

    if not get_employee_by_id(employee_id):
        return jsonify({"success": False, "message": "Employee not found."}), 404

    supabase.table("employees").update({"status": new_status}).eq("employee_id", employee_id).execute()
    return jsonify({"success": True, "message": f"Employee status updated to {new_status}."}), 200


# ----------------------------------------------------------------
# ADMIN — Delete Employee
# ----------------------------------------------------------------
@app.route("/admin/employees/<employee_id>", methods=["DELETE"])
@login_required(role="admin")
def admin_delete_employee(employee_id):
    if not get_employee_by_id(employee_id):
        return jsonify({"success": False, "message": "Employee not found."}), 404

    supabase.table("employees").delete().eq("employee_id", employee_id).execute()
    return jsonify({"success": True, "message": "Employee deleted successfully."}), 200


# ================================================================
# DOCUMENTS — Upload (metadata only; extend with Supabase Storage
# for real file uploads if needed)
# ================================================================
@app.route("/documents/upload", methods=["POST"])
@login_required()
def upload_document():
    data = request.get_json(silent=True) or {}
    file_name = data.get("fileName")
    file_size = data.get("fileSize", "0 KB")

    if not file_name:
        return jsonify({"success": False, "message": "fileName is required."}), 400

    employee_id = session.get("employeeId", "ADMIN")
    supabase.table("documents").insert({
        "employee_id": employee_id,
        "file_name": file_name,
        "file_size": file_size
    }).execute()
    return jsonify({"success": True, "message": "Document uploaded successfully."}), 201


# ================================================================
# NOTIFICATIONS
# ================================================================
@app.route("/notifications/mark-all-read", methods=["POST"])
@login_required(role="employee")
def mark_all_read():
    employee_id = session.get("employeeId")
    supabase.table("notifications").update({"read": True}).eq("employee_id", employee_id).execute()
    return jsonify({"success": True, "message": "All notifications marked as read."}), 200


# ================================================================
# MAINTENANCE REQUESTS
# ================================================================
@app.route("/maintenance/new", methods=["POST"])
@login_required(role="employee")
def new_maintenance_request():
    data = request.get_json(silent=True) or {}
    description = data.get("description")
    category = data.get("category", "General")

    if not description:
        return jsonify({"success": False, "message": "Description is required."}), 400

    employee_id = session.get("employeeId")
    existing_count = len(supabase.table("maintenance_requests").select("id").execute().data)
    ticket_id = f"#MR-{existing_count + 1:03d}"

    supabase.table("maintenance_requests").insert({
        "employee_id": employee_id,
        "ticket_id": ticket_id,
        "description": description,
        "category": category,
        "status": "pending"
    }).execute()

    return jsonify({"success": True, "message": "Maintenance request submitted.", "ticketId": ticket_id}), 201


# ================================================================
# LOGOUT
# ================================================================
@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return jsonify({"success": True, "message": "Logged out successfully."}), 200


# ================================================================
# SESSION CHECK
# ================================================================
@app.route("/whoami", methods=["GET"])
def whoami():
    if "user_type" not in session:
        return jsonify({"success": False, "authenticated": False}), 200

    if session["user_type"] == "employee":
        user = get_employee_by_id(session.get("employeeId"))
        return jsonify({"success": True, "authenticated": True, "role": "employee",
                         "user": serialize_employee(user)}), 200

    if session["user_type"] == "admin":
        return jsonify({"success": True, "authenticated": True, "role": "admin",
                         "adminId": session.get("adminId")}), 200

    return jsonify({"success": False, "authenticated": False}), 200


# ================================================================
# ERROR HANDLERS
# ================================================================
@app.errorhandler(404)
def not_found(e):
    return jsonify({"success": False, "message": "Route not found."}), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({"success": False, "message": "Internal server error."}), 500


# ================================================================
# MAIN ENTRY POINT
# ================================================================
if __name__ == "__main__":
    seed_default_admin()
    app.run(debug=True, host="0.0.0.0", port=5000)