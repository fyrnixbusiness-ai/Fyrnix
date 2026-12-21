import os
import tempfile
import unittest

import app as guestflow
from werkzeug.security import generate_password_hash


class RouteSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = guestflow.DB_PATH
        self.original_admin_email = os.environ.get("ADMIN_EMAIL")
        self.original_admin_password = os.environ.get("ADMIN_PASSWORD")
        self.original_admin_password_hash = os.environ.get("ADMIN_PASSWORD_HASH")
        guestflow.DB_PATH = os.path.join(self.temp_dir.name, "guestflow-test.db")
        guestflow.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_COOKIE_SECURE=False)
        self.client = guestflow.app.test_client()
        guestflow.init_db()
        os.environ["ADMIN_EMAIL"] = "owner@example.test"
        os.environ["ADMIN_PASSWORD"] = "test-password"
        os.environ.pop("ADMIN_PASSWORD_HASH", None)

    def tearDown(self):
        guestflow.DB_PATH = self.original_db_path
        if self.original_admin_email is None:
            os.environ.pop("ADMIN_EMAIL", None)
        else:
            os.environ["ADMIN_EMAIL"] = self.original_admin_email
        if self.original_admin_password is None:
            os.environ.pop("ADMIN_PASSWORD", None)
        else:
            os.environ["ADMIN_PASSWORD"] = self.original_admin_password
        if self.original_admin_password_hash is None:
            os.environ.pop("ADMIN_PASSWORD_HASH", None)
        else:
            os.environ["ADMIN_PASSWORD_HASH"] = self.original_admin_password_hash
        self.temp_dir.cleanup()

    def test_workspace_pages_require_authentication(self):
        protected_gets = (
            "/app",
            "/enquiry/1",
            "/knowledge",
            "/customers",
            "/customer/customer@example.test",
            "/templates",
            "/analytics",
            "/settings",
        )
        for path in protected_gets:
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 302)
                self.assertIn("/login", response.headers["Location"])

    def test_workspace_mutations_require_authentication(self):
        protected_posts = (
            "/logout",
            "/enquiry/1/task",
            "/enquiry/1/tasks-from-brief",
            "/task/1/toggle",
            "/enquiry/1/note",
            "/enquiry/1/manage",
            "/enquiry/1/approve",
            "/enquiry/1/close",
            "/enquiry/1/draft",
            "/enquiry/1/save",
            "/enquiry/1/send",
            "/knowledge/1/delete",
            "/templates/1/delete",
        )
        for path in protected_posts:
            with self.subTest(path=path):
                response = self.client.post(path, data={})
                self.assertEqual(response.status_code, 302)
                self.assertIn("/login", response.headers["Location"])


    def create_enquiry(self, status="new", draft=None):
        with guestflow.db() as conn:
            cur = conn.execute(
                "INSERT INTO enquiries(name,email,subject,message,status,draft,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                ("Test Customer", "customer@example.test", "Tour enquiry",
                 "We would like to book a tour.", status, draft, guestflow.now()),
            )
            return cur.lastrowid

    def login(self):
        response = self.client.post(
            "/login",
            data={"email": "owner@example.test", "password": "test-password"},
        )
        self.assertEqual(response.status_code, 302)

    def enquiry_status(self, enquiry_id):
        with guestflow.db() as conn:
            row = conn.execute(
                "SELECT status,draft FROM enquiries WHERE id=?", (enquiry_id,)
            ).fetchone()
            return row["status"], row["draft"]

    def test_opening_new_enquiry_starts_work(self):
        enquiry_id = self.create_enquiry()
        self.login()
        response = self.client.get(f"/enquiry/{enquiry_id}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.enquiry_status(enquiry_id)[0], "in_progress")

    def test_saving_draft_does_not_approve_or_send(self):
        enquiry_id = self.create_enquiry(status="in_progress")
        self.login()
        response = self.client.post(
            f"/enquiry/{enquiry_id}/save", data={"draft": "A proposed reply."}
        )
        self.assertEqual(response.status_code, 302)
        status, draft = self.enquiry_status(enquiry_id)
        self.assertEqual(status, "in_progress")
        self.assertEqual(draft, "A proposed reply.")

    def test_approval_requires_a_saved_draft(self):
        enquiry_id = self.create_enquiry(status="in_progress")
        self.login()
        self.client.post(f"/enquiry/{enquiry_id}/approve")
        self.assertEqual(self.enquiry_status(enquiry_id)[0], "in_progress")

    def test_editing_approved_reply_revokes_approval(self):
        enquiry_id = self.create_enquiry(status="approved", draft="Previously approved.")
        self.login()
        response = self.client.post(
            f"/enquiry/{enquiry_id}/save", data={"draft": "Changed reply."}
        )
        self.assertEqual(response.status_code, 302)
        status, draft = self.enquiry_status(enquiry_id)
        self.assertEqual(status, "in_progress")
        self.assertEqual(draft, "Changed reply.")

    def test_send_is_blocked_until_reply_is_approved(self):
        enquiry_id = self.create_enquiry(status="in_progress", draft="Draft.")
        self.login()
        response = self.client.post(f"/enquiry/{enquiry_id}/send")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.enquiry_status(enquiry_id)[0], "in_progress")


    def test_saved_draft_can_be_explicitly_approved(self):
        enquiry_id = self.create_enquiry(status="in_progress", draft="Ready for review.")
        self.login()
        response = self.client.post(f"/enquiry/{enquiry_id}/approve")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.enquiry_status(enquiry_id)[0], "approved")

    def test_close_is_a_separate_explicit_action(self):
        enquiry_id = self.create_enquiry(status="sent")
        self.login()
        response = self.client.post(f"/enquiry/{enquiry_id}/close")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.enquiry_status(enquiry_id)[0], "closed")

    def test_security_headers_are_applied_to_public_responses(self):
        response = self.client.get("/enquiry/new")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
        self.assertEqual(response.headers.get("Permissions-Policy"), "camera=(), microphone=(), geolocation=()")
        self.assertEqual(response.headers.get("Content-Security-Policy"), "frame-ancestors 'none'")

    def test_hsts_is_set_for_https_responses(self):
        response = self.client.get("/health", base_url="https://guestflow.example.test")
        self.assertIn("max-age=31536000", response.headers.get("Strict-Transport-Security", ""))

    def test_public_enquiry_form_remains_public(self):
        self.assertEqual(self.client.get("/enquiry/new").status_code, 200)

    def test_login_establishes_session_and_grants_workspace_access(self):
        response = self.client.post(
            "/login?next=%2Fapp",
            data={"email": "owner@example.test", "password": "test-password"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/app")
        self.assertEqual(self.client.get("/app").status_code, 200)


    def test_login_accepts_a_password_hash_and_prefers_it_to_plaintext(self):
        os.environ["ADMIN_PASSWORD_HASH"] = generate_password_hash("hash-password")
        response = self.client.post(
            "/login",
            data={"email": "owner@example.test", "password": "hash-password"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/app").status_code, 200)

        self.client.post("/logout")
        rejected = self.client.post(
            "/login",
            data={"email": "owner@example.test", "password": "test-password"},
        )
        self.assertEqual(rejected.status_code, 200)

    def test_login_is_rate_limited_after_ten_failed_attempts(self):
        for _ in range(10):
            response = self.client.post(
                "/login",
                data={"email": "owner@example.test", "password": "wrong-password"},
            )
            self.assertEqual(response.status_code, 200)
        blocked = self.client.post(
            "/login",
            data={"email": "owner@example.test", "password": "test-password"},
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(self.client.get("/app").status_code, 302)

    def test_successful_login_clears_previous_failed_attempts(self):
        for _ in range(3):
            self.client.post(
                "/login",
                data={"email": "owner@example.test", "password": "wrong-password"},
            )
        self.login()
        with guestflow.db() as conn:
            failures = conn.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE ip_address='127.0.0.1'"
            ).fetchone()[0]
        self.assertEqual(failures, 0)

    def test_login_rejects_external_redirect_even_with_valid_credentials(self):
        response = self.client.post(
            "/login?next=https%3A%2F%2Fevil.example",
            data={"email": "owner@example.test", "password": "test-password"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/app")


if __name__ == "__main__":
    unittest.main()
