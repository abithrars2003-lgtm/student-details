import http.client
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

import demo


class LmsAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = demo.DB_PATH
        demo.DB_PATH = Path(self.temp_dir.name) / "auth-test.sqlite3"
        demo.initialize_database()
        with demo.SESSION_LOCK:
            demo.LEARNER_SESSIONS.clear()
            demo.ACTIVE_SESSIONS.clear()
        self.server = demo.ThreadingHTTPServer(("127.0.0.1", 0), demo.ContactRequestHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.host, self.port = self.server.server_address

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        demo.DB_PATH = self.original_db_path
        with demo.SESSION_LOCK:
            demo.LEARNER_SESSIONS.clear()
            demo.ACTIVE_SESSIONS.clear()
        self.temp_dir.cleanup()

    def request(self, method, path, payload=None, cookie=None):
        connection = http.client.HTTPConnection(self.host, self.port)
        headers = {"Host": f"{self.host}:{self.port}"}
        if method in ("POST", "DELETE"):
            headers["Origin"] = f"http://{self.host}:{self.port}"
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        body = json.dumps(payload) if payload is not None else None
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        result = response.read()
        headers = dict(response.getheaders())
        connection.close()
        return response.status, headers, result

    def test_auth_pages_are_served(self):
        for path in (
            "/app/register.html",
            "/app/login.html",
            "/app/auth.css",
            "/app/auth.js",
            "/app/dashboard.html",
            "/app/dashboard.css",
            "/app/dashboard.js",
            "/app/admin",
            "/app/admin.css",
            "/app/admin.js",
        ):
            with self.subTest(path=path):
                status, _, _ = self.request("GET", path)
                self.assertEqual(status, 200)

    def test_registration_login_and_session(self):
        status, _, body = self.request("GET", "/api/auth/session")
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body),
            {"authenticated": False, "user": None},
        )

        payload = {
            "name": "Learner One",
            "email": "Learner@Example.com",
            "whatsapp": "+1 555 123 4567",
            "password": "a-secure-test-password",
        }
        status, _, body = self.request("POST", "/api/auth/register", payload)
        self.assertEqual(status, 201)
        registered = json.loads(body)["user"]
        self.assertEqual(registered["email"], "learner@example.com")
        self.assertTrue(registered["registered_at"])

        with sqlite3.connect(demo.DB_PATH) as connection:
            row = connection.execute(
                """
                SELECT name, email, whatsapp, password_salt, password_hash,
                       iterations, registered_at
                FROM lms_users
                """
            ).fetchone()
        self.assertEqual(row[0:3], ("Learner One", "learner@example.com", "+15551234567"))
        self.assertNotEqual(row[4], payload["password"].encode())
        self.assertEqual(row[5], demo.PASSWORD_ITERATIONS)
        self.assertEqual(row[6], registered["registered_at"])

        status, _, _ = self.request(
            "POST",
            "/api/auth/register",
            {**payload, "email": "learner@example.com"},
        )
        self.assertEqual(status, 409)
        status, _, _ = self.request(
            "POST",
            "/api/auth/register",
            {
                **payload,
                "email": "another@example.com",
                "whatsapp": "(1) 555-123-4567",
            },
        )
        self.assertEqual(status, 409)

        status, _, _ = self.request(
            "POST",
            "/api/auth/login",
            {"email": payload["email"], "password": "wrong-password"},
        )
        self.assertEqual(status, 401)

        status, headers, body = self.request(
            "POST",
            "/api/auth/login",
            {"email": payload["email"], "password": payload["password"]},
        )
        self.assertEqual(status, 200)
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("lms_session=", headers["Set-Cookie"])
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        status, _, body = self.request("GET", "/api/auth/session", cookie=cookie)
        self.assertEqual(status, 200)
        session = json.loads(body)
        self.assertTrue(session["authenticated"])
        self.assertEqual(
            session["user"],
            {
                "name": "Learner One",
                "email": "learner@example.com",
                "whatsapp": "+15551234567",
                "registered_at": registered["registered_at"],
            },
        )
        self.assertNotIn("password", session["user"])

        with sqlite3.connect(demo.DB_PATH) as connection:
            outcomes = connection.execute(
                """
                SELECT outcome FROM lms_login_activity
                WHERE email = ? ORDER BY id
                """,
                ("learner@example.com",),
            ).fetchall()
        self.assertEqual(outcomes, [("failed",), ("success",)])

        status, _, _ = self.request("POST", "/api/auth/logout", cookie=cookie)
        self.assertEqual(status, 200)
        status, _, body = self.request("GET", "/api/auth/session", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["authenticated"])

    def test_admin_lists_bans_and_deletes_users(self):
        registration = {
            "name": "Manage Me",
            "email": "manage@example.com",
            "whatsapp": "15551234568",
            "password": "another-secure-test-password",
        }
        status, _, _ = self.request("POST", "/api/auth/register", registration)
        self.assertEqual(status, 201)
        demo.save_admin_credentials("site-admin", "admin-test-password")

        status, headers, _ = self.request(
            "POST",
            "/api/admin/login",
            {"username": "site-admin", "password": "admin-test-password"},
        )
        self.assertEqual(status, 200)
        admin_cookie = headers["Set-Cookie"].split(";", 1)[0]

        status, _, body = self.request("GET", "/api/admin/lms/users")
        self.assertEqual(status, 401)
        self.assertEqual(
            json.loads(body)["error"],
            "Please sign in as an administrator.",
        )

        status, _, body = self.request(
            "GET",
            "/api/admin/lms/users",
            cookie=admin_cookie,
        )
        self.assertEqual(status, 200)
        user = json.loads(body)["users"][0]
        self.assertEqual(user["email"], "manage@example.com")
        user_id = user["id"]

        status, _, body = self.request(
            "POST",
            f"/api/admin/lms/users/{user_id}/ban",
            {"banned": True},
            admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["message"], "User banned.")

        status, _, body = self.request(
            "POST",
            "/api/auth/login",
            {"email": registration["email"], "password": registration["password"]},
        )
        self.assertEqual(status, 403)
        self.assertEqual(
            json.loads(body)["error"],
            "This account is disabled. Please contact the administrator.",
        )

        status, _, body = self.request(
            "POST",
            f"/api/admin/lms/users/{user_id}/ban",
            {"banned": False},
            admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["message"], "User unbanned.")
        status, headers, _ = self.request(
            "POST",
            "/api/auth/login",
            {"email": registration["email"], "password": registration["password"]},
        )
        self.assertEqual(status, 200)
        learner_cookie = headers["Set-Cookie"].split(";", 1)[0]

        status, _, body = self.request(
            "POST",
            f"/api/admin/lms/users/{user_id}/ban",
            {"banned": True},
            admin_cookie,
        )
        self.assertEqual(status, 200)
        status, _, body = self.request(
            "GET",
            "/api/auth/session",
            cookie=learner_cookie,
        )
        self.assertFalse(json.loads(body)["authenticated"])

        status, _, body = self.request(
            "GET",
            "/api/admin/lms/users",
            cookie=admin_cookie,
        )
        listed_user = json.loads(body)["users"][0]
        self.assertTrue(listed_user["is_banned"])

        status, _, body = self.request(
            "DELETE",
            f"/api/admin/lms/users/{user_id}",
            cookie=admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["message"], "User deleted.")
        status, _, body = self.request(
            "GET",
            "/api/admin/lms/users",
            cookie=admin_cookie,
        )
        self.assertEqual(json.loads(body)["users"], [])
        self.assertTrue(json.loads(body)["activity"])


if __name__ == "__main__":
    unittest.main()
