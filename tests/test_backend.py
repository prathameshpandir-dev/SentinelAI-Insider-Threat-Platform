import os
import sys
import unittest
from datetime import datetime

# Add root folder to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.db_client import get_db
from backend.trust_score import evaluate_event_deduction, recalculate_score
from backend.app import app

class TestGarudaAIBackend(unittest.TestCase):
    
    @classmethod
    def setUpClass(cls):
        # Configure app in testing mode
        app.config["TESTING"] = True
        cls.client = app.test_client()
        cls.db = get_db()

    def test_01_evaluate_event_deduction(self):
        """Test score engine point deduction evaluations."""
        # 1. Normal logon (no deductions)
        normal_logon = {
            "type": "logon",
            "details": {
                "is_after_hours": False,
                "is_known_device": True,
                "location": "New York"
            }
        }
        deductions = evaluate_event_deduction(normal_logon)
        self.assertEqual(len(deductions), 0)

        # 2. Anomalous logon (after hours + unknown device)
        bad_logon = {
            "type": "logon",
            "details": {
                "is_after_hours": True,
                "is_known_device": False,
                "location": "Beijing"
            }
        }
        deductions = evaluate_event_deduction(bad_logon)
        self.assertEqual(len(deductions), 2)
        total_deduction = sum(d[1] for d in deductions)
        self.assertEqual(total_deduction, 15.0) # 5.0 (after hours) + 10.0 (unknown)

        # 3. Restricted File Read
        restricted_file = {
            "type": "file",
            "details": {
                "file_sensitivity": "Restricted",
                "file_size_mb": 45.0,
                "action": "Read"
            }
        }
        deductions = evaluate_event_deduction(restricted_file)
        self.assertEqual(len(deductions), 1)
        self.assertEqual(deductions[0][1], 15.0) # restricted_file_access (-15)

    def test_02_recalculate_score(self):
        """Test chronological score calculation and recovery."""
        emp = self.db.employees.find_one({})
        emp_id = emp["employee_id"] if emp else "CEL0561"
        score = recalculate_score(self.db, emp_id)
        employee = self.db.employees.find_one({"employee_id": emp_id})
        
        # Verify score matches saved field
        self.assertEqual(score, employee["current_score"])

    def test_03_api_health(self):
        """Verify health check endpoint returns 200."""
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "healthy")

    def test_04_api_get_employees(self):
        """Verify fetching employee list returns loaded dataset items."""
        res = self.client.get("/api/employees")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIsInstance(data, list)
        self.assertGreater(len(data), 0)

    def test_05_api_get_timeline(self):
        """Verify timeline query returns 200 response."""
        emp = self.db.employees.find_one({})
        emp_id = emp["employee_id"] if emp else "CEL0561"
        res = self.client.get(f"/api/employees/{emp_id}/timeline")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIsInstance(data, list)

    def test_06_api_alerts(self):
        """Verify alerts listing returns active threats."""
        res = self.client.get("/api/alerts")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIsInstance(data, list)

    def test_07_api_simulation_flow(self):
        """Verify end-to-end simulation trigger, score recalc, and alert injection."""
        emp = self.db.employees.find_one({})
        emp_id = emp["employee_id"] if emp else "CEL0561"
        
        # Trigger simulation for active dataset employee
        res = self.client.post("/api/simulate", json={
            "scenario": "mass_download",
            "employee_id": emp_id
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        
        # Verify recalculation took place
        self.assertLess(data["new_score"], 90.0)
        self.assertEqual(data["events_injected"], 30)
        
        # Verify alert was created
        alert = self.db.alerts.find_one({"alert_id": data["alert_id"]})
        self.assertIsNotNone(alert)
        self.assertEqual(alert["type"], "Mass File Download")

        # 3. Clean up simulator logs
        self.client.post("/api/reset")

if __name__ == "__main__":
    unittest.main()
