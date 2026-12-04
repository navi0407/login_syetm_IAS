import os
import re
import secrets
import hmac
from datetime import datetime, timedelta

import bcrypt
import certifi
import pymysql
from dotenv import load_dotenv
from flask import Flask, jsonify, request, session, send_from_directory
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv() 

MIN_PASSWORD_LENGTH = 12        
MAX_PASSWORD_BYTES = 72         

MAX_FAILED_ATTEMPTS = 5         
LOCKOUT_MINUTES = 15           
SESSION_MINUTES = 15            
RATE_LIMIT = "20 per 15 minutes"  
BCRYPT_COST = 12                

AUDIT_LOG_LIMIT = 50           
ADMIN_ROLE = "admin"
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,30}$")        
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")     

MESSAGES = {
    "bad_login": "Invalid username or password.",
    "locked": "Account temporarily locked. Try again in 15 minutes.",
    "bad_details": "Check your details: username 3-30 letters/numbers/_, valid email, "
                   "password of 12+ characters with upper case, lower case and a number, "
                   "and consent ticked.",
    "taken": "Username or email is already in use.",
    "bad_request": "Invalid request.",
    "not_logged_in": "Please log in.",
    "forbidden": "Forbidden.",
    "too_many": "Too many attempts. Please try again later.",
    "generic_error": "Something went wrong. Try again.",
}

DB_HOST = os.getenv("DB_HOST")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_USER = os.getenv("DB_USER")
DB_PASSWORD = os.getenv("DB_PASS")
DB_NAME = os.getenv("DB_NAME")
DB_USE_TLS = os.getenv("DB_USE_TLS", "false") == "true"   # true for cloud databases such as TiDB
IS_PRODUCTION = os.getenv("APP_ENV") == "production"

app = Flask(__name__, static_folder="public", static_url_path="")
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]             
app.config["SESSION_COOKIE_HTTPONLY"] = True                    
app.config["SESSION_COOKIE_SAMESITE"] = "Strict"                 
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION              
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=SESSION_MINUTES)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024                     

CONTENT_SECURITY_POLICY = {
    "default-src": "'self'",
    "style-src": ["'self'", "https://fonts.googleapis.com"],
    "font-src": ["https://fonts.gstatic.com"],
    "object-src": "'none'",
}
Talisman(app, force_https=IS_PRODUCTION, content_security_policy=CONTENT_SECURITY_POLICY)

limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")

FAKE_HASH = bcrypt.hashpw(b"fake-password", bcrypt.gensalt(BCRYPT_COST))

def get_connection():
    """Open a connection to the database."""
    if DB_USE_TLS:
        # Cloud database: the connection must be encrypted (TLS)
        return pymysql.connect(
            host=DB_HOST, port=DB_PORT, user=DB_USER,
            password=DB_PASSWORD, database=DB_NAME,
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=True,
            ssl_ca=certifi.where(),          # list of trusted certificate authorities
            ssl_verify_cert=True,            # check the server's certificate
            ssl_verify_identity=True,        # check the server name matches
        )

    # Local database (XAMPP / MySQL on this computer)
    return pymysql.connect(
        host=DB_HOST, port=DB_PORT, user=DB_USER,
        password=DB_PASSWORD, database=DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )


def run_select_one(sql, values=()):
    """Run a SELECT and return the first row (or None)."""
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(sql, values)       
    row = cursor.fetchone()
    connection.close()
    return row


def run_select_all(sql, values=()):
    """Run a SELECT and return every row."""
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(sql, values)
    rows = cursor.fetchall()
    connection.close()
    return rows


def run_change(sql, values=()):
    """Run an INSERT or UPDATE."""
    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute(sql, values)
    connection.close()


def find_user(username):
    """Return the user row for this username, or None if not found."""
    return run_select_one("SELECT * FROM users WHERE username = %s", (username,))

def write_log(user_id, username, event):
    """Save who did what, and from which IP address."""
    try:
        run_change(
            "INSERT INTO audit_logs (user_id, username_tried, event, ip) VALUES (%s, %s, %s, %s)",
            (user_id, str(username)[:50], event, request.remote_addr),
        )
    except Exception:
        pass    

def username_is_valid(username):
    if not isinstance(username, str):
        return False
    return USERNAME_PATTERN.match(username) is not None


def email_is_valid(email):
    if not isinstance(email, str):
        return False
    return EMAIL_PATTERN.match(email) is not None


def password_is_strong(password):
    if not isinstance(password, str):
        return False
    if len(password) < MIN_PASSWORD_LENGTH:
        return False
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        return False
    has_lower = re.search("[a-z]", password) is not None
    has_upper = re.search("[A-Z]", password) is not None
    has_number = re.search("[0-9]", password) is not None
    return has_lower and has_upper and has_number

def error_response(message, status_code):
    """Send an error message to the browser."""
    return jsonify(error=message), status_code

def is_logged_in():
    return "user" in session

def is_admin():
    if not is_logged_in():
        return False
    return session["user"]["role"] == ADMIN_ROLE

def user_is_locked(user):
    """True if the account is still inside its lockout time."""
    if user["locked_until"] is None:
        return False
    return user["locked_until"] > datetime.now()

def record_failed_attempt(user):
    """Add one failed attempt. Lock the account after too many."""
    attempts = user["failed_attempts"] + 1
    if attempts >= MAX_FAILED_ATTEMPTS:
        unlock_time = datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)
        run_change("UPDATE users SET failed_attempts = 0, locked_until = %s WHERE id = %s",
                   (unlock_time, user["id"]))
    else:
        run_change("UPDATE users SET failed_attempts = %s WHERE id = %s",
                   (attempts, user["id"]))


def csrf_token_is_valid():
    """Compare the token sent by the page with the one saved in the session."""
    saved_token = session.get("csrf")
    sent_token = request.headers.get("X-CSRF-Token", "")
    if not saved_token:
        return False
    return hmac.compare_digest(sent_token, saved_token)

@app.before_request
def check_csrf_token():
    """Runs before every request. Blocks forged POST requests."""
    if request.method != "POST":
        return
    if not request.path.startswith("/api"):
        return
    if not csrf_token_is_valid():
        return error_response(MESSAGES["bad_request"], 403)

@app.get("/")
def home_page():
    return send_from_directory(app.static_folder, "index.html")

@app.get("/api/csrf")
def get_csrf_token():
    """Give the page a secret token to attach to every POST."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return jsonify(token=session["csrf"])


@app.post("/api/register")
@limiter.limit(RATE_LIMIT)
def register():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    email = data.get("email", "")
    password = data.get("password", "")
    consent = data.get("consent")

    if not username_is_valid(username):
        return error_response(MESSAGES["bad_details"], 400)
    if not email_is_valid(email):
        return error_response(MESSAGES["bad_details"], 400)
    if not password_is_strong(password):
        return error_response(MESSAGES["bad_details"], 400)
    if consent is not True:
        return error_response(MESSAGES["bad_details"], 400)

    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(BCRYPT_COST)).decode()

    try:
        run_change(
            "INSERT INTO users (username, email, password_hash, consent_at) VALUES (%s, %s, %s, %s)",
            (username, email.lower(), password_hash, datetime.now()),
        )
    except pymysql.err.IntegrityError:
        return error_response(MESSAGES["taken"], 409)

    write_log(None, username, "REGISTER")
    return jsonify(message="Account created. You can log in now."), 201

@app.post("/api/login")
@limiter.limit(RATE_LIMIT)
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")

    if not isinstance(username, str) or not isinstance(password, str):
        return error_response(MESSAGES["bad_login"], 401)
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        return error_response(MESSAGES["bad_login"], 401)

    user = find_user(username)
    if user is None:
        bcrypt.checkpw(password.encode(), FAKE_HASH)
        write_log(None, username, "LOGIN_FAIL")
        return error_response(MESSAGES["bad_login"], 401)

    if user_is_locked(user):
        write_log(user["id"], user["username"], "LOGIN_LOCKED")
        return error_response(MESSAGES["locked"], 423)

    password_is_correct = bcrypt.checkpw(password.encode(), user["password_hash"].encode())
    if not password_is_correct:
        record_failed_attempt(user)
        write_log(user["id"], user["username"], "LOGIN_FAIL")
        return error_response(MESSAGES["bad_login"], 401)

    run_change("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = %s", (user["id"],))
    session.clear()                       
    session.permanent = True              
    session["user"] = {"id": user["id"], "username": user["username"], "role": user["role"]}
    session["csrf"] = secrets.token_hex(32)
    write_log(user["id"], user["username"], "LOGIN_OK")
    return jsonify(message="Welcome!", csrf=session["csrf"])

@app.get("/api/me")
def current_user():
    if not is_logged_in():
        return error_response(MESSAGES["not_logged_in"], 401)
    return jsonify(session["user"])

@app.post("/api/logout")
def logout():
    if not is_logged_in():
        return error_response(MESSAGES["not_logged_in"], 401)
    user = session["user"]
    session.clear()
    write_log(user["id"], user["username"], "LOGOUT")
    return jsonify(message="Logged out.")

@app.get("/api/admin/logs")
def audit_log():
    if not is_logged_in():
        return error_response(MESSAGES["not_logged_in"], 401)
    if not is_admin():
        return error_response(MESSAGES["forbidden"], 403)

    rows = run_select_all(
        "SELECT id, username_tried, event, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT %s",
        (AUDIT_LOG_LIMIT,),
    )
    logs = []
    for row in rows:
        row["created_at"] = str(row["created_at"]) 
        logs.append(row)
    return jsonify(logs)

@app.errorhandler(Exception)
def handle_any_error(error):
    print("SERVER ERROR:", error, flush=True)   # shows the real problem in the terminal only
    status_code = getattr(error, "code", 500)
    if not isinstance(status_code, int):
        status_code = 500
    if status_code == 429:
        return error_response(MESSAGES["too_many"], 429)
    return error_response(MESSAGES["generic_error"], status_code)

if __name__ == "__main__":
    app.run(port=3000, debug=False)