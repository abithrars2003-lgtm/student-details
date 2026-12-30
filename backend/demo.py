import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import closing
from getpass import getpass
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(
    os.environ.get(
        "DB_PATH",
        str(Path(__file__).resolve().parent / "contacts.sqlite3"),
    )
)
MAX_REQUEST_BYTES = 16_384
MAX_NAME_LENGTH = 100
MAX_EMAIL_LENGTH = 254
MAX_MESSAGE_LENGTH = 5_000
PASSWORD_ITERATIONS = 600_000
SESSION_LIFETIME_SECONDS = 8 * 60 * 60
SESSION_COOKIE = "admin_session"
LEARNER_SESSION_COOKIE = "lms_session"
SESSION_LOCK = threading.Lock()
ACTIVE_SESSIONS = {}
LEARNER_SESSIONS = {}
EMAIL_PATTERN = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
WHATSAPP_PATTERN = re.compile(r"\+?[\d ()-]{7,20}")
STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/about.html": "about.html",
    "/hi.html": "hi.html",
    "/contact.html": "contact.html",
    "/admin.html": "admin.html",
    "/styles.css": "styles.css",
    "/script.js": "script.js",
    "/app/register.html": "app/register.html",
    "/app/login.html": "app/login.html",
    "/app/auth.css": "app/auth.css",
    "/app/auth.js": "app/auth.js",
    "/app/dashboard.html": "app/dashboard.html",
    "/app/dashboard.css": "app/dashboard.css",
    "/app/dashboard.js": "app/dashboard.js",
    "/app/admin": "app/admin.html",
    "/app/admin.html": "app/admin.html",
    "/app/admin.css": "app/admin.css",
    "/app/admin.js": "app/admin.js",
}


def initialize_database():
    with closing(sqlite3.connect(DB_PATH)) as connection, connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS contact_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_users (
                username TEXT PRIMARY KEY,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                iterations INTEGER NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS lms_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                whatsapp TEXT NOT NULL,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                iterations INTEGER NOT NULL,
                registered_at TEXT NOT NULL DEFAULT (
                    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                )
            )
            """
        )
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(lms_users)")
        }
        if "is_banned" not in columns:
            connection.execute(
                "ALTER TABLE lms_users ADD COLUMN is_banned INTEGER NOT NULL DEFAULT 0"
            )

        phones = {}
        users = connection.execute(
            "SELECT id, whatsapp FROM lms_users"
        ).fetchall()
        for user_id, whatsapp in users:
            digits = re.sub(r"\D", "", whatsapp)
            if not 7 <= len(digits) <= 15:
                raise RuntimeError(
                    f"Cannot migrate LMS user {user_id}: invalid WhatsApp number."
                )
            normalized = f"+{digits}"
            existing_user = phones.get(normalized)
            if existing_user is not None:
                raise RuntimeError(
                    "Cannot migrate duplicate LMS WhatsApp numbers for users "
                    f"{existing_user} and {user_id}."
                )
            phones[normalized] = user_id
            if whatsapp != normalized:
                connection.execute(
                    "UPDATE lms_users SET whatsapp = ? WHERE id = ?",
                    (normalized, user_id),
                )

        connection.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_lms_users_whatsapp_unique
            ON lms_users (whatsapp)
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS lms_login_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                email TEXT NOT NULL,
                outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failed', 'banned')),
                attempted_at TEXT NOT NULL DEFAULT (
                    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                )
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_lms_login_activity_attempted
            ON lms_login_activity (attempted_at, id)
            """
        )


def save_admin_credentials(username, password):
    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    with closing(sqlite3.connect(DB_PATH)) as connection, connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO admin_users
                (username, password_salt, password_hash, iterations)
            VALUES (?, ?, ?, ?)
            """,
            (username, salt, password_hash, PASSWORD_ITERATIONS),
        )


def configure_admin_from_prompt():
    username = input("Admin username: ").strip()
    password = getpass("Admin password: ")
    confirmation = getpass("Confirm admin password: ")
    if not username or not password:
        raise SystemExit("Username and password must not be empty.")
    if password != confirmation:
        raise SystemExit("The passwords did not match.")

    initialize_database()
    save_admin_credentials(username, password)
    print("Admin account saved with a salted PBKDF2 password hash.")


class ContactRequestHandler(BaseHTTPRequestHandler):
    def _send_json(self, status, payload, headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _read_json(self):
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Send the request as JSON."})
            return None

        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send_json(400, {"error": "Invalid request size."})
            return None

        if content_length < 0 or content_length > MAX_REQUEST_BYTES:
            self._send_json(413, {"error": "The submitted request is too large."})
            return None

        try:
            payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON request."})
            return None

        if not isinstance(payload, dict):
            self._send_json(400, {"error": "Request must be a JSON object."})
            return None
        return payload

    def _has_same_origin(self):
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        return bool(host) and origin == f"http://{host}"

    def _session_token(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None

        cookie = cookies.get(SESSION_COOKIE)
        if cookie is None:
            return None

        token = cookie.value
        with SESSION_LOCK:
            expires_at = ACTIVE_SESSIONS.get(token)
            if expires_at is None:
                return None
            if expires_at <= time.monotonic():
                ACTIVE_SESSIONS.pop(token, None)
                return None
        return token

    def _learner_session_email(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None

        cookie = cookies.get(LEARNER_SESSION_COOKIE)
        if cookie is None:
            return None

        token = cookie.value
        with SESSION_LOCK:
            session = LEARNER_SESSIONS.get(token)
            if session is None:
                return None
            email, expires_at = session
            if expires_at <= time.monotonic():
                LEARNER_SESSIONS.pop(token, None)
                return None
        return email

    def _auth_register(self):
        if not self._has_same_origin():
            self._send_json(403, {"error": "Request origin was rejected."})
            return

        payload = self._read_json()
        if payload is None:
            return
        name = payload.get("name")
        email = payload.get("email")
        whatsapp = payload.get("whatsapp")
        password = payload.get("password")
        if not all(isinstance(value, str) for value in (name, email, whatsapp, password)):
            self._send_json(400, {"error": "Complete all registration fields."})
            return

        name = name.strip()
        email = email.strip().lower()
        whatsapp = whatsapp.strip()
        if not name or len(name) > MAX_NAME_LENGTH:
            self._send_json(400, {"error": "Enter a name of 1 to 100 characters."})
            return
        if len(email) > MAX_EMAIL_LENGTH or not EMAIL_PATTERN.fullmatch(email):
            self._send_json(400, {"error": "Enter a valid email address."})
            return
        digits = re.sub(r"\D", "", whatsapp)
        if not WHATSAPP_PATTERN.fullmatch(whatsapp) or not 7 <= len(digits) <= 15:
            self._send_json(400, {"error": "Enter a valid WhatsApp number with 7 to 15 digits."})
            return
        whatsapp = f"+{digits}"
        if not 8 <= len(password) <= 128:
            self._send_json(400, {"error": "Password must be 8 to 128 characters."})
            return

        salt = secrets.token_bytes(16)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
        )
        try:
            with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                cursor = connection.execute(
                    """
                    INSERT INTO lms_users
                        (name, email, whatsapp, password_salt, password_hash, iterations)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (name, email, whatsapp, salt, password_hash, PASSWORD_ITERATIONS),
                )
                user = connection.execute(
                    """
                    SELECT name, email, whatsapp, registered_at
                    FROM lms_users WHERE id = ?
                    """,
                    (cursor.lastrowid,),
                ).fetchone()
        except sqlite3.IntegrityError:
            self._send_json(
                409,
                {"error": "An account already uses this email or WhatsApp number."},
            )
            return
        except sqlite3.Error:
            self.log_error("Could not save LMS registration.")
            self._send_json(500, {"error": "Your account could not be created. Please try again."})
            return

        self._send_json(
            201,
            {
                "message": "Your LMS account has been created. You can now sign in.",
                "user": {
                    "name": user[0],
                    "email": user[1],
                    "whatsapp": user[2],
                    "registered_at": user[3],
                },
            },
        )

    def _auth_login(self):
        if not self._has_same_origin():
            self._send_json(403, {"error": "Request origin was rejected."})
            return

        payload = self._read_json()
        if payload is None:
            return
        email = payload.get("email")
        password = payload.get("password")
        if not isinstance(email, str) or not isinstance(password, str):
            self._send_json(400, {"error": "Enter your email and password."})
            return
        email = email.strip().lower()
        if len(email) > MAX_EMAIL_LENGTH or not EMAIL_PATTERN.fullmatch(email):
            self._send_json(400, {"error": "Enter a valid email address."})
            return

        try:
            with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                user = connection.execute(
                    """
                    SELECT id, name, password_salt, password_hash, iterations, is_banned
                    FROM lms_users WHERE email = ?
                    """,
                    (email,),
                ).fetchone()
        except sqlite3.Error:
            self.log_error("Could not load LMS account for sign-in.")
            self._send_json(500, {"error": "Sign-in is temporarily unavailable."})
            return

        if user is None:
            hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), b"\0" * 16, PASSWORD_ITERATIONS
            )
            if not self._record_lms_login(None, email, "failed"):
                self._send_json(500, {"error": "Sign-in activity could not be recorded."})
                return
            self._send_json(401, {"error": "Email or password is incorrect."})
            return

        user_id, name, salt, expected_hash, iterations, is_banned = user
        if not 1 <= iterations <= 2_000_000:
            self._send_json(401, {"error": "Email or password is incorrect."})
            return
        actual_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        if not hmac.compare_digest(actual_hash, expected_hash):
            if not self._record_lms_login(user_id, email, "failed"):
                self._send_json(500, {"error": "Sign-in activity could not be recorded."})
                return
            self._send_json(401, {"error": "Email or password is incorrect."})
            return
        if is_banned:
            if not self._record_lms_login(user_id, email, "banned"):
                self._send_json(500, {"error": "Sign-in activity could not be recorded."})
                return
            self._send_json(
                403,
                {"error": "This account is disabled. Please contact the administrator."},
            )
            return

        with SESSION_LOCK:
            try:
                with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                    current_user = connection.execute(
                        "SELECT is_banned FROM lms_users WHERE id = ?",
                        (user_id,),
                    ).fetchone()
            except sqlite3.Error:
                self.log_error("Could not confirm LMS account status.")
                self._send_json(500, {"error": "Sign-in is temporarily unavailable."})
                return

            if current_user is None:
                if not self._record_lms_login(user_id, email, "failed"):
                    self._send_json(500, {"error": "Sign-in activity could not be recorded."})
                    return
                self._send_json(401, {"error": "Email or password is incorrect."})
                return
            if current_user[0]:
                if not self._record_lms_login(user_id, email, "banned"):
                    self._send_json(500, {"error": "Sign-in activity could not be recorded."})
                    return
                self._send_json(
                    403,
                    {"error": "This account is disabled. Please contact the administrator."},
                )
                return
            if not self._record_lms_login(user_id, email, "success"):
                self._send_json(500, {"error": "Sign-in activity could not be recorded."})
                return

            token = secrets.token_urlsafe(32)
            LEARNER_SESSIONS[token] = (
                email,
                time.monotonic() + SESSION_LIFETIME_SECONDS,
            )

        cookie = (
            f"{LEARNER_SESSION_COOKIE}={token}; Path=/; HttpOnly; "
            f"SameSite=Strict; Max-Age={SESSION_LIFETIME_SECONDS}"
        )
        self._send_json(
            200,
            {"message": f"Welcome back, {name}. You are signed in."},
            {"Set-Cookie": cookie},
        )

    def _record_lms_login(self, user_id, email, outcome):
        try:
            with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                connection.execute(
                    """
                    INSERT INTO lms_login_activity (user_id, email, outcome)
                    VALUES (?, ?, ?)
                    """,
                    (user_id, email, outcome),
                )
        except sqlite3.Error:
            self.log_error("Could not save LMS login activity.")
            return False
        return True

    def _admin_lms_users(self):
        if not self._require_admin("Please sign in as an administrator."):
            return
        try:
            with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                connection.row_factory = sqlite3.Row
                users = connection.execute(
                    """
                    SELECT
                        u.id, u.name, u.email, u.whatsapp, u.registered_at,
                        u.is_banned,
                        COUNT(CASE WHEN a.outcome = 'success' THEN 1 END)
                            AS successful_logins,
                        MAX(CASE WHEN a.outcome = 'success' THEN a.attempted_at END)
                            AS last_login_at
                    FROM lms_users AS u
                    LEFT JOIN lms_login_activity AS a ON a.user_id = u.id
                    GROUP BY u.id
                    ORDER BY u.registered_at DESC, u.id DESC
                    """
                ).fetchall()
                activity = connection.execute(
                    """
                    SELECT a.email, u.name, a.outcome, a.attempted_at
                    FROM lms_login_activity AS a
                    LEFT JOIN lms_users AS u ON u.id = a.user_id
                    ORDER BY a.attempted_at DESC, a.id DESC
                    LIMIT 100
                    """
                ).fetchall()
        except sqlite3.Error:
            self.log_error("Could not load LMS users or login activity.")
            self._send_json(500, {"error": "User information could not be loaded."})
            return

        self._send_json(
            200,
            {
                "users": [dict(row) for row in users],
                "activity": [dict(row) for row in activity],
            },
        )

    def _admin_set_lms_user_banned(self, user_id):
        if not self._has_same_origin():
            self._send_json(403, {"error": "Request origin was rejected."})
            return
        if not self._require_admin("Please sign in as an administrator."):
            return
        payload = self._read_json()
        if payload is None:
            return
        banned = payload.get("banned")
        if not isinstance(banned, bool):
            self._send_json(400, {"error": "Choose whether to ban this user."})
            return

        try:
            with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                cursor = connection.execute(
                    "UPDATE lms_users SET is_banned = ? WHERE id = ?",
                    (int(banned), user_id),
                )
                user = connection.execute(
                    "SELECT email FROM lms_users WHERE id = ?",
                    (user_id,),
                ).fetchone()
        except sqlite3.Error:
            self.log_error("Could not update LMS user ban status.")
            self._send_json(500, {"error": "The user status could not be updated."})
            return
        if cursor.rowcount == 0 or user is None:
            self._send_json(404, {"error": "User not found."})
            return
        if banned:
            self._revoke_lms_sessions(user[0])
        self._send_json(
            200,
            {"message": "User banned." if banned else "User unbanned."},
        )

    def _revoke_lms_sessions(self, email):
        with SESSION_LOCK:
            tokens = [
                token
                for token, (session_email, _) in LEARNER_SESSIONS.items()
                if session_email == email
            ]
            for token in tokens:
                LEARNER_SESSIONS.pop(token, None)

    def _admin_delete_lms_user(self, user_id):
        if not self._has_same_origin():
            self._send_json(403, {"error": "Request origin was rejected."})
            return
        if not self._require_admin("Please sign in as an administrator."):
            return
        try:
            with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                user = connection.execute(
                    "SELECT email FROM lms_users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if user is None:
                    self._send_json(404, {"error": "User not found."})
                    return
                connection.execute("DELETE FROM lms_users WHERE id = ?", (user_id,))
        except sqlite3.Error:
            self.log_error("Could not delete LMS user.")
            self._send_json(500, {"error": "The user could not be deleted."})
            return
        self._revoke_lms_sessions(user[0])
        self._send_json(200, {"message": "User deleted."})

    def _auth_logout(self):
        if not self._has_same_origin():
            self._send_json(403, {"error": "Request origin was rejected."})
            return

        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            cookies = SimpleCookie()
        cookie = cookies.get(LEARNER_SESSION_COOKIE)
        if cookie is not None:
            with SESSION_LOCK:
                LEARNER_SESSIONS.pop(cookie.value, None)
        self._send_json(
            200,
            {"message": "You have signed out."},
            {
                "Set-Cookie": (
                    f"{LEARNER_SESSION_COOKIE}=; Path=/; HttpOnly; "
                    "SameSite=Strict; Max-Age=0"
                )
            },
        )

    def _require_admin(self, error_message="Please sign in to manage messages."):
        if self._session_token() is None:
            self._send_json(401, {"error": error_message})
            return False
        return True

    def _verify_admin_password(self, username, password):
        with closing(sqlite3.connect(DB_PATH)) as connection, connection:
            row = connection.execute(
                """
                SELECT password_salt, password_hash, iterations
                FROM admin_users WHERE username = ?
                """,
                (username,),
            ).fetchone()

        if row is None:
            hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), b"\0" * 16, PASSWORD_ITERATIONS)
            return False

        salt, expected_hash, iterations = row
        if not 1 <= iterations <= 2_000_000:
            return False
        actual_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations
        )
        return hmac.compare_digest(actual_hash, expected_hash)

    def _admin_login(self):
        if not self._has_same_origin():
            self._send_json(403, {"error": "Request origin was rejected."})
            return

        payload = self._read_json()
        if payload is None:
            return
        username = payload.get("username")
        password = payload.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            self._send_json(400, {"error": "Enter a username and password."})
            return

        try:
            authenticated = self._verify_admin_password(username.strip(), password)
        except sqlite3.Error:
            self.log_error("Could not verify admin credentials.")
            self._send_json(500, {"error": "Sign-in is temporarily unavailable."})
            return
        if not authenticated:
            self._send_json(401, {"error": "Invalid username or password."})
            return

        token = secrets.token_urlsafe(32)
        with SESSION_LOCK:
            ACTIVE_SESSIONS[token] = time.monotonic() + SESSION_LIFETIME_SECONDS
        cookie = (
            f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; "
            f"SameSite=Strict; Max-Age={SESSION_LIFETIME_SECONDS}"
        )
        self._send_json(
            200,
            {"message": "Signed in."},
            {"Set-Cookie": cookie},
        )

    def _admin_logout(self):
        if not self._has_same_origin():
            self._send_json(403, {"error": "Request origin was rejected."})
            return

        token = self._session_token()
        if token is not None:
            with SESSION_LOCK:
                ACTIVE_SESSIONS.pop(token, None)
        self._send_json(
            200,
            {"message": "Signed out."},
            {"Set-Cookie": f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"},
        )

    def _get_messages(self):
        with closing(sqlite3.connect(DB_PATH)) as connection, connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                """
                SELECT id, name, email, message, created_at
                FROM contact_messages ORDER BY id DESC
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def _get_message(self, message_id):
        with closing(sqlite3.connect(DB_PATH)) as connection, connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                """
                SELECT id, name, email, message, created_at
                FROM contact_messages WHERE id = ?
                """,
                (message_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/auth/session":
            email = self._learner_session_email()
            if email is None:
                self._send_json(200, {"authenticated": False, "user": None})
                return

            try:
                with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                    user = connection.execute(
                        """
                        SELECT name, email, whatsapp, registered_at, is_banned
                        FROM lms_users WHERE email = ?
                        """,
                        (email,),
                    ).fetchone()
            except sqlite3.Error:
                self.log_error("Could not verify the LMS session.")
                self._send_json(500, {"error": "Your session could not be verified."})
                return

            if user is None:
                self._send_json(200, {"authenticated": False, "user": None})
                return
            if user[4]:
                self._send_json(200, {"authenticated": False, "user": None})
                return
            self._send_json(
                200,
                {
                    "authenticated": True,
                    "user": {
                        "name": user[0],
                        "email": user[1],
                        "whatsapp": user[2],
                        "registered_at": user[3],
                    },
                },
            )
            return
        if path == "/api/admin/session":
            self._send_json(200, {"authenticated": self._session_token() is not None})
            return
        if path == "/api/admin/lms/users":
            self._admin_lms_users()
            return

        if path == "/api/admin/messages" or re.fullmatch(r"/api/admin/messages/\d+", path):
            if not self._require_admin():
                return
            try:
                if path == "/api/admin/messages":
                    self._send_json(200, {"messages": self._get_messages()})
                    return
                message_id = int(path.rsplit("/", 1)[1])
                message = self._get_message(message_id)
            except sqlite3.Error:
                self.log_error("Could not read contact messages from SQLite.")
                self._send_json(500, {"error": "Messages could not be loaded."})
                return
            if message is None:
                self._send_json(404, {"error": "Message not found."})
                return
            self._send_json(200, message)
            return

        filename = STATIC_FILES.get(path)
        if filename is None:
            self.send_error(404)
            return

        try:
            body = (ROOT / filename).read_bytes()
        except OSError:
            self.send_error(404)
            return

        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/api/auth/register":
            self._auth_register()
            return
        if path == "/api/auth/login":
            self._auth_login()
            return
        if path == "/api/auth/logout":
            self._auth_logout()
            return
        if path == "/api/admin/login":
            self._admin_login()
            return
        if path == "/api/admin/logout":
            self._admin_logout()
            return
        match = re.fullmatch(r"/api/admin/lms/users/(\d+)/ban", path)
        if match is not None:
            self._admin_set_lms_user_banned(int(match.group(1)))
            return
        if path != "/api/contact":
            self._send_json(404, {"error": "Not found."})
            return

        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Send the form as JSON."})
            return

        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send_json(400, {"error": "Invalid request size."})
            return

        if content_length < 0 or content_length > MAX_REQUEST_BYTES:
            self._send_json(413, {"error": "The submitted message is too large."})
            return

        try:
            payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON request."})
            return

        if not isinstance(payload, dict):
            self._send_json(400, {"error": "Submit a name, email, and message."})
            return

        name = payload.get("name")
        email = payload.get("email")
        message = payload.get("message")
        if not all(isinstance(value, str) for value in (name, email, message)):
            self._send_json(400, {"error": "Submit a name, email, and message."})
            return

        name = name.strip()
        email = email.strip()
        message = message.strip()
        if not name or len(name) > MAX_NAME_LENGTH:
            self._send_json(400, {"error": "Enter a name of 1 to 100 characters."})
            return
        if len(email) > MAX_EMAIL_LENGTH or not EMAIL_PATTERN.fullmatch(email):
            self._send_json(400, {"error": "Enter a valid email address."})
            return
        if not message or len(message) > MAX_MESSAGE_LENGTH:
            self._send_json(400, {"error": "Enter a message of 1 to 5000 characters."})
            return

        try:
            with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                connection.execute(
                    """
                    INSERT INTO contact_messages (name, email, message)
                    VALUES (?, ?, ?)
                    """,
                    (name, email, message),
                )
        except sqlite3.Error:
            self.log_error("Could not save contact message to SQLite.")
            self._send_json(500, {"error": "Your message could not be saved. Please try again."})
            return

        self._send_json(201, {"message": "Thanks! Your message has been sent."})

    def do_DELETE(self):
        lms_user_match = re.fullmatch(r"/api/admin/lms/users/(\d+)", urlsplit(self.path).path)
        if lms_user_match is not None:
            self._admin_delete_lms_user(int(lms_user_match.group(1)))
            return

        match = re.fullmatch(r"/api/admin/messages/(\d+)", urlsplit(self.path).path)
        if match is None:
            self._send_json(404, {"error": "Not found."})
            return
        if not self._has_same_origin():
            self._send_json(403, {"error": "Request origin was rejected."})
            return
        if not self._require_admin():
            return

        try:
            with closing(sqlite3.connect(DB_PATH)) as connection, connection:
                cursor = connection.execute(
                    "DELETE FROM contact_messages WHERE id = ?",
                    (int(match.group(1)),),
                )
                deleted = cursor.rowcount
        except sqlite3.Error:
            self.log_error("Could not delete contact message from SQLite.")
            self._send_json(500, {"error": "The message could not be deleted."})
            return

        if not deleted:
            self._send_json(404, {"error": "Message not found."})
            return
        self._send_empty(204)


def main():
    if len(sys.argv) > 1:
        if sys.argv[1:] == ["--set-admin"]:
            configure_admin_from_prompt()
            return
        raise SystemExit("Usage: python backend/demo.py [--set-admin]")

    initialize_database()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer((host, port), ContactRequestHandler)
    print(f"Website running at http://{host}:{port}/contact.html")
    print(f"Admin page: http://{host}:{port}/admin.html")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
