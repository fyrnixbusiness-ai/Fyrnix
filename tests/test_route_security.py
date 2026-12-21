import os
import sqlite3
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
        os.environ["ADMIN_EMAIL"] = "owner@example.test"
        os.environ["ADMIN_PASSWORD"] = "test-password"
        os.environ.pop("ADMIN_PASSWORD_HASH", None)
        self.client = guestflow.app.test_client()
        guestflow.init_db()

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

    def test_team_owner_can_create_single_use_employee_invitation(self):
        self.login()
        response = self.client.post("/team", data={
            "email": "agent@example.test", "display_name": "Team Agent", "role": "agent"
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"/invite/", response.data)
        with guestflow.db() as conn:
            invite = conn.execute("SELECT * FROM invitations WHERE email=?", ("agent@example.test",)).fetchone()
            self.assertIsNotNone(invite)
            self.assertNotIn("agent@example.test", invite["token_hash"])
            self.assertEqual(invite["role"], "agent")
            self.assertIsNone(conn.execute("SELECT id FROM users WHERE email=?", ("agent@example.test",)).fetchone())

    def test_invitation_acceptance_creates_hashed_password_and_is_single_use(self):
        self.login()
        response = self.client.post("/team", data={
            "email": "agent@example.test", "display_name": "Team Agent", "role": "agent"
        })
        import re
        match = re.search(rb"/invite/([A-Za-z0-9_-]+)", response.data)
        self.assertIsNotNone(match)
        token = match.group(1).decode("ascii")
        accepted = self.client.post(f"/invite/{token}", data={
            "password": "a-very-long-test-password", "confirm_password": "a-very-long-test-password"
        })
        self.assertEqual(accepted.status_code, 302)
        with guestflow.db() as conn:
            user = conn.execute("SELECT * FROM users WHERE email=?", ("agent@example.test",)).fetchone()
            self.assertEqual(user["role"], "agent")
            self.assertNotEqual(user["password_hash"], "a-very-long-test-password")
            self.assertEqual(user["company_id"], "legacy-company")
        replay = self.client.get(f"/invite/{token}")
        self.assertEqual(replay.status_code, 404)

    def test_viewer_role_cannot_mutate_workspace(self):
        self.login()
        response = self.client.post("/team", data={
            "email": "viewer@example.test", "display_name": "Read Only", "role": "viewer"
        })
        import re
        token = re.search(rb"/invite/([A-Za-z0-9_-]+)", response.data).group(1).decode("ascii")
        self.client.post(f"/invite/{token}", data={
            "password": "a-very-long-test-password", "confirm_password": "a-very-long-test-password"
        })
        self.client.post("/logout")
        login = self.client.post("/login", data={
            "email": "viewer@example.test", "password": "a-very-long-test-password"
        })
        self.assertEqual(login.status_code, 302)
        self.assertEqual(self.client.get("/app").status_code, 200)
        self.assertEqual(self.client.post("/knowledge", data={"title": "No", "content": "Write"}).status_code, 403)

    def test_deactivated_user_loses_existing_session(self):
        self.login()
        user_id = self._session_user_id()
        with guestflow.db() as conn:
            conn.execute("UPDATE users SET active=0 WHERE id=?", (user_id,))
        response = self.client.get("/app")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def _session_user_id(self):
        with self.client.session_transaction() as sess:
            return sess.get("user_id")

    def test_owner_can_disable_and_reactivate_an_employee(self):
        self.login()
        response = self.client.post("/team", data={
            "email": "agent@example.test", "display_name": "Team Agent", "role": "agent"
        })
        import re
        token = re.search(rb"/invite/([A-Za-z0-9_-]+)", response.data).group(1).decode("ascii")
        self.client.post(f"/invite/{token}", data={
            "password": "a-very-long-test-password", "confirm_password": "a-very-long-test-password"
        })
        with guestflow.db() as conn:
            agent_id = conn.execute("SELECT id FROM users WHERE email=?", ("agent@example.test",)).fetchone()["id"]
        disabled = self.client.post(f"/team/{agent_id}/toggle")
        self.assertEqual(disabled.status_code, 302)
        with guestflow.db() as conn:
            self.assertEqual(conn.execute("SELECT active FROM users WHERE id=?", (agent_id,)).fetchone()["active"], 0)
        self.client.post(f"/team/{agent_id}/toggle")
        with guestflow.db() as conn:
            self.assertEqual(conn.execute("SELECT active FROM users WHERE id=?", (agent_id,)).fetchone()["active"], 1)

    def test_admin_cannot_invite_another_admin(self):
        self.login()
        invite = self.client.post("/team", data={
            "email": "admin2@example.test", "display_name": "Admin Two", "role": "admin"
        })
        import re
        token = re.search(rb"/invite/([A-Za-z0-9_-]+)", invite.data).group(1).decode("ascii")
        self.client.post(f"/invite/{token}", data={
            "password": "a-very-long-test-password", "confirm_password": "a-very-long-test-password"
        })
        self.client.post("/logout")
        self.client.post("/login", data={
            "email": "admin2@example.test", "password": "a-very-long-test-password"
        })
        denied = self.client.post("/team", data={
            "email": "admin3@example.test", "display_name": "Admin Three", "role": "admin"
        })
        self.assertEqual(denied.status_code, 403)

    def test_company_scoping_blocks_cross_workspace_enquiry_and_knowledge_access(self):
        self.login()
        legacy_id = self.create_enquiry()
        with guestflow.db() as conn:
            conn.execute(
                "INSERT INTO companies(id,name,slug,status,created_at) VALUES(?,?,?,?,?)",
                ("company-b", "Company B", "company-b", "active", guestflow.now()),
            )
            conn.execute(
                "INSERT INTO users(id,company_id,email,display_name,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,1,?)",
                ("user-b", "company-b", "owner-b@example.test", "Company B Owner",
                 generate_password_hash("company-b-password"), "owner", guestflow.now()),
            )
            conn.execute(
                "INSERT INTO enquiries(name,email,subject,message,status,created_at,company_id) VALUES(?,?,?,?,?,?,?)",
                ("B Customer", "b@example.test", "B enquiry", "Private B message", "new", guestflow.now(), "company-b"),
            )
            conn.execute(
                "INSERT INTO knowledge(title,content,updated_at,company_id) VALUES(?,?,?,?)",
                ("B private facts", "Company B only", guestflow.now(), "company-b"),
            )
        self.client.post("/logout")
        login = self.client.post("/login", data={
            "email": "owner-b@example.test", "password": "company-b-password"
        })
        self.assertEqual(login.status_code, 302)
        self.assertEqual(self.client.get(f"/enquiry/{legacy_id}").status_code, 404)
        self.assertEqual(self.client.post(f"/enquiry/{legacy_id}/note", data={"note": "Cross-tenant"}).status_code, 404)
        knowledge = self.client.get("/knowledge")
        self.assertEqual(knowledge.status_code, 200)
        self.assertIn(b"B private facts", knowledge.data)
        self.assertNotIn(b"Company information", knowledge.data)

    def test_company_scoping_blocks_cross_workspace_customer_history_tasks_and_mutations(self):
        enquiry_id = self.create_enquiry()
        self.login()
        self.client.post(f"/enquiry/{enquiry_id}/task", data={"title": "Private task"})
        self.client.post(f"/enquiry/{enquiry_id}/note", data={"note": "Private team note"})
        with guestflow.db() as conn:
            task_id = conn.execute(
                "SELECT id FROM enquiry_tasks WHERE enquiry_id=? AND company_id=?",
                (enquiry_id, "legacy-company"),
            ).fetchone()["id"]
            conn.execute(
                "INSERT INTO companies(id,name,slug,status,created_at) VALUES(?,?,?,?,?)",
                ("company-c", "Company C", "company-c", "active", guestflow.now()),
            )
            conn.execute(
                "INSERT INTO users(id,company_id,email,display_name,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,1,?)",
                ("user-c", "company-c", "owner-c@example.test", "Company C Owner",
                 generate_password_hash("company-c-password"), "owner", guestflow.now()),
            )
        self.client.post("/logout")
        login = self.client.post("/login", data={
            "email": "owner-c@example.test", "password": "company-c-password"
        })
        self.assertEqual(login.status_code, 302)

        self.assertEqual(self.client.get("/customers").status_code, 200)
        self.assertNotIn(b"customer@example.test", self.client.get("/customers").data)
        self.assertEqual(self.client.get("/customer/customer@example.test").status_code, 404)
        self.assertEqual(self.client.get(f"/enquiry/{enquiry_id}").status_code, 404)
        self.assertEqual(self.client.post(f"/enquiry/{enquiry_id}/task", data={"title": "Intrusion"}).status_code, 404)
        self.assertEqual(self.client.post(f"/enquiry/{enquiry_id}/tasks-from-brief").status_code, 404)
        self.assertEqual(self.client.post(f"/task/{task_id}/toggle").status_code, 404)
        self.assertEqual(self.client.post(f"/enquiry/{enquiry_id}/note", data={"note": "Intrusion"}).status_code, 404)
        self.assertEqual(self.client.post(f"/enquiry/{enquiry_id}/manage", data={
            "priority": "urgent", "assigned_user_id": "", "follow_up_at": ""
        }).status_code, 404)
        self.assertEqual(self.client.post(f"/enquiry/{enquiry_id}/save", data={"draft": "Intrusion"}).status_code, 404)
        self.assertEqual(self.client.post(f"/enquiry/{enquiry_id}/approve").status_code, 404)
        self.assertEqual(self.client.post(f"/enquiry/{enquiry_id}/close").status_code, 404)
        self.assertEqual(self.client.post(f"/enquiry/{enquiry_id}/send").status_code, 404)
        self.assertEqual(self.client.get("/analytics").status_code, 200)

    def test_assignment_rejects_employee_from_another_company(self):
        enquiry_id = self.create_enquiry(status="in_progress")
        self.login()
        with guestflow.db() as conn:
            conn.execute(
                "INSERT INTO companies(id,name,slug,status,created_at) VALUES(?,?,?,?,?)",
                ("company-b", "Company B", "company-b", "active", guestflow.now()),
            )
            conn.execute(
                "INSERT INTO users(id,company_id,email,display_name,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,1,?)",
                ("user-b", "company-b", "agent-b@example.test", "Other Company Agent",
                 generate_password_hash("company-b-password"), "agent", guestflow.now()),
            )
        response = self.client.post(f"/enquiry/{enquiry_id}/manage", data={
            "priority": "normal", "assigned_user_id": "user-b", "follow_up_at": ""
        })
        self.assertEqual(response.status_code, 400)
        with guestflow.db() as conn:
            row = conn.execute("SELECT assigned_user_id FROM enquiries WHERE id=?", (enquiry_id,)).fetchone()
            self.assertIsNone(row["assigned_user_id"])

    def test_database_rejects_cross_company_child_and_assignment_references(self):
        enquiry_id = self.create_enquiry(status="in_progress")
        with guestflow.db() as conn:
            conn.execute(
                "INSERT INTO companies(id,name,slug,status,created_at) VALUES(?,?,?,?,?)",
                ("company-b", "Company B", "company-b", "active", guestflow.now()),
            )
            conn.execute(
                "INSERT INTO users(id,company_id,email,display_name,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,1,?)",
                ("user-b", "company-b", "agent-b@example.test", "Other Company Agent",
                 generate_password_hash("company-b-password"), "agent", guestflow.now()),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO internal_notes(enquiry_id,note,created_at,company_id) VALUES(?,?,?,?)",
                    (enquiry_id, "cross-company note", guestflow.now(), "company-b"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO enquiries(name,email,subject,message,status,created_at,company_id,assigned_user_id) VALUES(?,?,?,?,?,?,?,?)",
                    ("Bad assignment", "bad@example.test", "Bad", "Bad", "new", guestflow.now(), "legacy-company", "user-b"),
                )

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


    def test_login_accepts_a_stored_password_hash(self):
        password_hash = generate_password_hash("hash-password")
        with guestflow.db() as conn:
            conn.execute("UPDATE users SET password_hash=? WHERE email=?", (password_hash, "owner@example.test"))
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

    def test_assignment_dropdown_lists_active_company_members_and_saves_selection(self):
        enquiry_id = self.create_enquiry(status="in_progress")
        with guestflow.db() as conn:
            conn.execute(
                "INSERT INTO users(id,company_id,email,display_name,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,1,?)",
                ("agent-1", "legacy-company", "agent@example.test", "Team Agent",
                 generate_password_hash("agent-password"), "agent", guestflow.now()),
            )
        self.login()
        detail = self.client.get(f"/enquiry/{enquiry_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b'name="assigned_user_id"', detail.data)
        self.assertIn(b'Team Agent', detail.data)
        saved = self.client.post(f"/enquiry/{enquiry_id}/manage", data={
            "priority": "high", "assigned_user_id": "agent-1", "follow_up_at": ""
        })
        self.assertEqual(saved.status_code, 302)
        with guestflow.db() as conn:
            row = conn.execute(
                "SELECT assigned_user_id,assigned_to,priority FROM enquiries WHERE id=? AND company_id=?",
                (enquiry_id, "legacy-company"),
            ).fetchone()
        self.assertEqual(row["assigned_user_id"], "agent-1")
        self.assertEqual(row["assigned_to"], "Team Agent")
        self.assertEqual(row["priority"], "high")

    def test_public_enquiries_always_enter_the_legacy_workspace(self):
        with guestflow.db() as conn:
            conn.execute(
                "INSERT INTO companies(id,name,slug,status,created_at) VALUES(?,?,?,?,?)",
                ("company-b", "Company B", "company-b", "active", guestflow.now()),
            )
            conn.execute(
                "INSERT INTO users(id,company_id,email,display_name,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,1,?)",
                ("user-b", "company-b", "owner-b@example.test", "Company B Owner",
                 generate_password_hash("company-b-password"), "owner", guestflow.now()),
            )
        self.client.post("/login", data={
            "email": "owner-b@example.test", "password": "company-b-password"
        })
        response = self.client.post("/enquiry/new", data={
            "name": "Public Customer", "email": "public@example.test",
            "subject": "Tour request", "message": "We would like to visit Reykjavik tomorrow."
        })
        self.assertEqual(response.status_code, 200)
        with guestflow.db() as conn:
            enquiry = conn.execute(
                "SELECT company_id FROM enquiries WHERE email=? ORDER BY id DESC LIMIT 1",
                ("public@example.test",),
            ).fetchone()
            activity = conn.execute(
                "SELECT company_id FROM activity WHERE action='received' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertEqual(enquiry["company_id"], "legacy-company")
        self.assertEqual(activity["company_id"], "legacy-company")


if __name__ == "__main__":
    unittest.main()
