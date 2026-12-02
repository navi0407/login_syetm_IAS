import os, re, secrets, hmac
from functools import wraps
from datetime import timedelta

import bcrypt
import pymysql
from dotenv import load_dotenv
from flask import Flask, jsonify, request, session, send_from_directory
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman

load_dotenv()
IS_PROD = os.getenv("APP_ENV") == "production"

app = Flask(__name__, static_folder="public", static_url_path="")
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],              # never hard-code secrets
    SESSION_COOKIE_HTTPONLY=True,                     # JS cannot read the cookie
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=IS_PROD,                    # HTTPS only in production
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15), # 15-minute session
    MAX_CONTENT_LENGTH=10 * 1024,                     # reject oversized bodies
)
CSP = {                                               # allow only our own files + Google Fonts
    "default-src": "'self'",
    "style-src": ["'self'", "https://fonts.googleapis.com"],
    "font-src": ["https://fonts.gstatic.com"],
    "object-src": "'none'",
}
Talisman(app, force_https=IS_PROD, content_security_policy=CSP)  # secure headers + CSP
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")  # Availability


# def get_db():
#     return pymysql.connect(
#         host=os.getenv("DB_HOST"), user=os.getenv("DB_USER"),
#         password=os.getenv("DB_PASS"), database=os.getenv("DB_NAME"),
#         cursorclass=pymysql.cursors.DictCursor, autocommit=True)
def get_db():
    return pymysql.connect(
        host=os.getenv("DB_HOST"),
        port=int(os.getenv("DB_PORT", 4000)),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASS"),
        database=os.getenv("DB_NAME"),
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        ssl_verify_cert=True,
        ssl_verify_identity=True
    )


def log(user_id, name, event):                        # Non-repudiation: audit trail
    try:
        conn = get_db()
        with conn.cursor() as c:
            c.execute("INSERT INTO audit_logs (user_id, username_tried, event, ip) VALUES (%s,%s,%s,%s)",
                      (user_id, (name or "")[:50], event, request.remote_addr))
        conn.close()
    except Exception:
        pass


USER_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def strong(p):                                        # password STANDARD
    return (isinstance(p, str) and 12 <= len(p) and len(p.encode()) <= 72
            and re.search(r"[a-z]", p) and re.search(r"[A-Z]", p) and re.search(r"\d", p))


def err(message, code):
    return jsonify(error=message), code


# ---------- CSRF protection (Integrity) ----------
@app.get("/api/csrf")
def csrf():
    session.setdefault("csrf", secrets.token_hex(32))
    return jsonify(token=session["csrf"])


@app.before_request
def check_csrf():
    if request.method == "POST" and request.path.startswith("/api"):
        sent = request.headers.get("X-CSRF-Token", "")
        if not session.get("csrf") or not hmac.compare_digest(sent, session["csrf"]):
            return err("Invalid request.", 403)


# ---------- access control (Fail-safe defaults + Complete mediation) ----------
def require_auth(f):
    @wraps(f)
    def wrapper(*a, **k):
        if "user" not in session:
            return err("Please log in.", 401)
        return f(*a, **k)
    return wrapper


def require_role(role):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **k):
            if session.get("user", {}).get("role") != role:
                return err("Forbidden.", 403)
            return f(*a, **k)
        return wrapper
    return deco


@app.get("/")
def home():
    return send_from_directory(app.static_folder, "index.html")


# ---------- register ----------
@app.post("/api/register")
@limiter.limit("20 per 15 minutes")
def register():
    d = request.get_json(silent=True) or {}
    username, email, password = d.get("username", ""), d.get("email", ""), d.get("password")
    if (not isinstance(username, str) or not USER_RE.match(username)
            or not isinstance(email, str) or not EMAIL_RE.match(email)
            or not strong(password) or d.get("consent") is not True):
        return err("Check your details: username 3-30 letters/numbers/_, valid email, password of "
                   "12+ characters with upper case, lower case and a number, and consent ticked.", 400)
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()   # salted + slow hash
    try:
        conn = get_db()
        with conn.cursor() as c:                      # parameterized query = no SQL injection
            c.execute("INSERT INTO users (username, email, password_hash, consent_at) VALUES (%s,%s,%s,NOW())",
                      (username, email.lower(), pw_hash))
        conn.close()
    except pymysql.err.IntegrityError:
        return err("Username or email is already in use.", 409)
    except Exception:
        return err("Something went wrong. Try again.", 500)   # no revealing errors
    log(None, username, "REGISTER")
    return jsonify(message="Account created. You can log in now."), 201


# ---------- login ----------
DUMMY = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(12))   # equalizes timing for unknown users


@app.post("/api/login")
@limiter.limit("20 per 15 minutes")
def login():
    d = request.get_json(silent=True) or {}
    username, password = d.get("username"), d.get("password")
    fail = lambda: err("Invalid username or password.", 401)    # same message always
    if not isinstance(username, str) or not isinstance(password, str) or len(password.encode()) > 72:
        return fail()
    try:
        conn = get_db()
        with conn.cursor() as c:
            c.execute("SELECT *, (locked_until IS NOT NULL AND locked_until > NOW()) AS is_locked "
                      "FROM users WHERE username = %s", (username,))
            u = c.fetchone()
            if not u:
                bcrypt.checkpw(password.encode(), DUMMY)
                log(None, username, "LOGIN_FAIL")
                return fail()
            if u["is_locked"]:
                log(u["id"], u["username"], "LOGIN_LOCKED")
                return err("Account temporarily locked. Try again in 15 minutes.", 423)
            if not bcrypt.checkpw(password.encode(), u["password_hash"].encode()):
                n = u["failed_attempts"] + 1
                if n >= 5:
                    c.execute("UPDATE users SET failed_attempts=0, locked_until=DATE_ADD(NOW(), INTERVAL 15 MINUTE) WHERE id=%s", (u["id"],))
                else:
                    c.execute("UPDATE users SET failed_attempts=%s WHERE id=%s", (n, u["id"]))
                log(u["id"], u["username"], "LOGIN_FAIL")
                return fail()
            c.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=%s", (u["id"],))
        conn.close()
    except Exception:
        return err("Something went wrong. Try again.", 500)
    session.clear()                                   # fresh session after login
    session.permanent = True
    session["user"] = {"id": u["id"], "username": u["username"], "role": u["role"]}
    session["csrf"] = secrets.token_hex(32)
    log(u["id"], u["username"], "LOGIN_OK")
    return jsonify(message="Welcome!", csrf=session["csrf"])


# ---------- protected routes ----------
@app.get("/api/me")
@require_auth
def me():
    return jsonify(session["user"])


@app.post("/api/logout")
@require_auth
def logout():
    u = session["user"]
    session.clear()
    log(u["id"], u["username"], "LOGOUT")
    return jsonify(message="Logged out.")


@app.get("/api/admin/logs")
@require_auth
@require_role("admin")
def admin_logs():
    conn = get_db()
    with conn.cursor() as c:
        c.execute("SELECT id, username_tried, event, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT 50")
        rows = c.fetchall()
    conn.close()
    for r in rows:
        r["created_at"] = str(r["created_at"])
    return jsonify(rows)


@app.errorhandler(Exception)
def handle_error(e):                                  # never leak stack traces
    code = getattr(e, "code", 500)
    return err("Request failed." if code != 404 else "Not found.", code if isinstance(code, int) else 500)


if __name__ == "__main__":
    app.run(port=3000, debug=False)                   # debug off: no revealing errors
