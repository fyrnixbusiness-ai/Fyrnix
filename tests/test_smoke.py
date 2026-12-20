import os
import tempfile
import unittest

DB_FILE = tempfile.mktemp(prefix="guestflow-test-", suffix=".db")
os.environ["DATABASE_PATH"] = DB_FILE
os.environ["SECRET_KEY"] = "test-secret-key"
os.environ["ADMIN_EMAIL"] = "admin@example.test"
os.environ["ADMIN_PASSWORD"] = "test-password"

from app import app

class GuestFlowSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        cls.client = app.test_client()

    def test_public_pages_render(self):
        for path in ("/", "/preview", "/login", "/enquiry/new", "/health"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)

    def test_workspace_pages_and_core_flow(self):
        response = self.client.post("/enquiry/new", data={
            "name": "Taylor Demo",
            "email": "taylor@example.test",
            "subject": "Tour information",
            "message": "Could you share more information?"
        })
        self.assertEqual(response.status_code, 200)

        response = self.client.post("/login", data={
            "email": "admin@example.test",
            "password": "test-password"
        })
        self.assertEqual(response.status_code, 302)

        for path in ("/app", "/customers", "/templates", "/analytics", "/settings", "/knowledge", "/enquiry/1"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)

        response = self.client.post("/templates", data={
            "title": "Acknowledgement",
            "subject": "We received your enquiry",
            "body": "Thank you for contacting our team."
        })
        self.assertEqual(response.status_code, 302)
        response = self.client.get("/templates")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Acknowledgement", response.data)

if __name__ == "__main__":
    unittest.main()
