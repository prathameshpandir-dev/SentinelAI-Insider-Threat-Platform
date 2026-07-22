import os
import sys
import unittest
from datetime import datetime, timedelta

# Add root folder to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.db_client import get_db
from backend.app import app
from backend.jit_pam import (
    evaluate_jit_risk,
    create_jit_token_request,
    process_jit_approval,
    revoke_jit_token,
    enforce_auto_expiry,
    get_pam_dashboard_metrics,
    SENSITIVE_RESOURCES
)

class TestJitPamEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config["TESTING"] = True
        cls.client = app.test_client()
        cls.db = get_db()
        
        # Ensure a clean baseline test employee
        cls.db.employees.delete_many({"employee_id": "EMP_TEST_JIT"})
        cls.db.employees.insert_one({
            "employee_id": "EMP_TEST_JIT",
            "full_name": "JIT Test Engineer",
            "department": "Engineering",
            "role": "DevOps",
            "is_privileged_user": True,
            "current_score": 95.0
        })

    @classmethod
    def tearDownClass(cls):
        cls.db.employees.delete_many({"employee_id": "EMP_TEST_JIT"})
        cls.db.events.delete_many({"employee_id": "EMP_TEST_JIT"})
        cls.db.jit_tokens.delete_many({"employee_id": "EMP_TEST_JIT"})

    def test_01_risk_matrix_evaluation(self):
        """Test risk level and approval decision matrix for various trust score thresholds."""
        # 1. Score >= 90: Instant Auto-Approval
        res = evaluate_jit_risk(self.db, "EMP_TEST_JIT", "Customer Database", 15)
        self.assertEqual(res["decision"], "approved")
        self.assertEqual(res["risk_level"], "low")
        self.assertEqual(res["required_approver"], "system")

        # 2. Score 70-89: Manager Approval
        self.db.employees.update_one({"employee_id": "EMP_TEST_JIT"}, {"$set": {"current_score": 75.0}})
        res = evaluate_jit_risk(self.db, "EMP_TEST_JIT", "Payroll Records", 15)
        self.assertEqual(res["decision"], "pending")
        self.assertEqual(res["risk_level"], "medium")
        self.assertEqual(res["required_approver"], "manager")

        # 3. Score 50-69: Security Team Approval
        self.db.employees.update_one({"employee_id": "EMP_TEST_JIT"}, {"$set": {"current_score": 55.0}})
        res = evaluate_jit_risk(self.db, "EMP_TEST_JIT", "Core Banking APIs", 15)
        self.assertEqual(res["decision"], "pending")
        self.assertEqual(res["risk_level"], "high")
        self.assertEqual(res["required_approver"], "security")

        # 4. Score < 50: Access Denied
        self.db.employees.update_one({"employee_id": "EMP_TEST_JIT"}, {"$set": {"current_score": 35.0}})
        res = evaluate_jit_risk(self.db, "EMP_TEST_JIT", "Financial Reports", 15)
        self.assertEqual(res["decision"], "denied")
        self.assertEqual(res["risk_level"], "critical")

    def test_02_create_and_approve_request(self):
        """Test token creation, manager approval, and status transition."""
        self.db.employees.update_one({"employee_id": "EMP_TEST_JIT"}, {"$set": {"current_score": 75.0}})
        
        token_doc, code = create_jit_token_request(
            db=self.db,
            employee_id="EMP_TEST_JIT",
            resource="Customer Database",
            purpose="Urgent DB Maintenance",
            justification="Ticket #JIRA-8801",
            duration_minutes=15
        )
        self.assertEqual(code, 201)
        self.assertEqual(token_doc["status"], "pending")
        token_id = token_doc["token_id"]

        # Approve by Manager
        res, app_code = process_jit_approval(
            db=self.db,
            token_id=token_id,
            approver_id="MGR_001",
            approver_role="manager",
            action="approve",
            notes="Approved for migration"
        )
        self.assertEqual(app_code, 200)
        
        updated = self.db.jit_tokens.find_one({"token_id": token_id})
        self.assertEqual(updated["status"], "active")
        self.assertIsNotNone(updated["expiry_time"])

    def test_03_emergency_revocation(self):
        """Test emergency kill-switch revoking an active JIT token."""
        # Create auto-approved token
        self.db.employees.update_one({"employee_id": "EMP_TEST_JIT"}, {"$set": {"current_score": 95.0}})
        token_doc, _ = create_jit_token_request(
            db=self.db,
            employee_id="EMP_TEST_JIT",
            resource="Admin Dashboard",
            purpose="Routine Audit",
            justification="Quarterly Check",
            duration_minutes=30
        )
        token_id = token_doc["token_id"]

        # Revoke via Kill-Switch
        res, rev_code = revoke_jit_token(
            db=self.db,
            token_id=token_id,
            revoker_id="SEC_ADMIN_01",
            revoker_role="admin",
            reason="Suspicious behavior detected"
        )
        self.assertEqual(rev_code, 200)
        
        updated = self.db.jit_tokens.find_one({"token_id": token_id})
        self.assertEqual(updated["status"], "revoked")

    def test_04_server_auto_expiry(self):
        """Test server-side auto-expiry when token expiry_time passes."""
        past_time = datetime.now() - timedelta(minutes=10)
        fake_token = {
            "token_id": "JIT-TOK-EXPIRED-TEST",
            "employee_id": "EMP_TEST_JIT",
            "resource": "Payroll Records",
            "status": "active",
            "generated_time": past_time - timedelta(minutes=15),
            "expiry_time": past_time,
            "duration_minutes": 15
        }
        self.db.jit_tokens.insert_one(fake_token)

        # Enforce expiry
        enforce_auto_expiry(self.db)
        
        updated = self.db.jit_tokens.find_one({"token_id": "JIT-TOK-EXPIRED-TEST"})
        self.assertEqual(updated["status"], "expired")

    def test_05_api_endpoints(self):
        """Test REST API routes for JIT PAM."""
        # 1. Resources endpoint
        res = self.client.get("/api/pam/resources")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("Customer Database", data)

        # 2. Metrics endpoint
        res = self.client.get("/api/pam/metrics")
        self.assertEqual(res.status_code, 200)
        metrics = res.get_json()
        self.assertIn("active_tokens", metrics)

if __name__ == "__main__":
    unittest.main()
