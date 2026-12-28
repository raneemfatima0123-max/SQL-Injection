import os
import tempfile
import unittest

fd, db_path = tempfile.mkstemp(suffix=".db")
os.close(fd)
os.unlink(db_path)
os.environ["SQLI_GUARD_DB"] = db_path
os.environ["SQLI_GUARD_SECRET"] = "test-secret"

import app as project


class SQLiGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        project.app.config.update(TESTING=True)
        cls.client = project.app.test_client()

    def test_health(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["ok"])

    def test_detection(self):
        attack = project.detect("1 UNION SELECT username,password_hash FROM lab_users")
        safe = project.detect("john")
        self.assertGreaterEqual(attack["score"], project.THRESHOLD)
        self.assertTrue(attack["malicious"])
        self.assertLess(safe["score"], project.THRESHOLD)

    def test_detection_handles_custom_payloads_and_avoids_false_safe_label(self):
        custom_attack = project.detect("' OR 'x' LIKE 'x' --")
        ordinary_sql = project.detect("SELECT * FROM users WHERE id=1")
        self.assertTrue(custom_attack["malicious"])
        self.assertEqual(custom_attack["verdict"], "MALICIOUS")
        self.assertEqual(ordinary_sql["verdict"], "NO_MATCH")
        self.assertTrue(ordinary_sql["sql_syntax"])
        self.assertIn("no SQL injection indicator matched", ordinary_sql["summary"])

    def test_scan_api_reports_custom_input_and_input_limit(self):
        client = project.app.test_client()
        csrf = client.get("/api/csrf").get_json()["token"]
        client.post(
            "/api/admin-login",
            headers={"X-CSRF-Token": csrf},
            data={"username": "admin", "password": "Admin@123"},
        )
        response = client.post(
            "/api/scan",
            headers={"X-CSRF-Token": csrf},
            data={"text": "' OR 'x' LIKE 'x' --"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["verdict"], "MALICIOUS")
        blocked = client.post(
            "/api/secure-login",
            headers={"X-CSRF-Token": csrf},
            data={"username": "' OR 'a'='a' --", "password": "x"},
        )
        self.assertEqual(blocked.status_code, 400)
        self.assertTrue(blocked.get_json()["blocked"])
        self.assertIn("detection", blocked.get_json())
        oversized = client.post(
            "/api/scan",
            headers={"X-CSRF-Token": csrf},
            data={"text": "x" * (project.MAX_SCAN_CHARS + 1)},
        )
        self.assertEqual(oversized.status_code, 413)

    def test_admin_login_requires_csrf(self):
        response = self.client.post("/api/admin-login", data={"username": "admin", "password": "Admin@123"})
        self.assertEqual(response.status_code, 403)

    def test_admin_login_and_dashboard(self):
        csrf = self.client.get("/api/csrf").get_json()["token"]
        response = self.client.post(
            "/api/admin-login",
            headers={"X-CSRF-Token": csrf},
            data={"username": "admin", "password": "Admin@123"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["ok"])
        self.assertEqual(self.client.get("/").status_code, 200)


if __name__ == "__main__":
    unittest.main()
