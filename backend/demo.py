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
SESSION_LOCK = threading.Lock()
ACTIVE_SESSIONS = {}
EMAIL_PATTERN = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/about.html": "about.html",
    "/hi.html": "hi.html",
    "/contact.html": "contact.html",
    "/admin.html": "admin.html",
    "/styles.css": "styles.css",
    "/script.js": "script.js",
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

    def _require_admin(self):
        if self._session_token() is None:
            self._send_json(401, {"error": "Please sign in to manage messages."})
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
        if path == "/api/admin/session":
            self._send_json(200, {"authenticated": self._session_token() is not None})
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
        if path == "/api/admin/login":
            self._admin_login()
            return
        if path == "/api/admin/logout":
            self._admin_logout()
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
