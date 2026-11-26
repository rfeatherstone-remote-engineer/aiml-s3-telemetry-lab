import unittest
from src.telemetry_lab import ALLOWED_VPCE, evaluate_s3_event, run_audit


class TestAIMLTelemetryLab(unittest.TestCase):
    def base(self):
        return {"id": "m1", "action": "s3:PutObject", "secure_transport": True, "ml_governance_approved": "true", "source_vpce": ALLOWED_VPCE, "retention_days": 1825}

    def test_compliant_model_event(self):
        self.assertTrue(evaluate_s3_event(self.base())["allowed"])

    def test_unapproved_ml_abac_denied(self):
        ev = {**self.base(), "ml_governance_approved": "false"}
        self.assertIn("DenyUnapprovedMLGovernanceABAC", evaluate_s3_event(ev)["violations"])

    def test_insecure_and_vpce_denied(self):
        ev = {**self.base(), "secure_transport": False, "source_vpce": "vpce-bad"}
        v = evaluate_s3_event(ev)["violations"]
        self.assertIn("DenyInsecureTransport", v)
        self.assertIn("DenyNonVPCEndpoint", v)

    def test_anti_clickops_blocked(self):
        ev = {**self.base(), "action": "s3:PutObjectRetention", "principal_arn": "arn:aws:iam::123456789012:user/admin"}
        self.assertIn("ForbidManualStateMutation", evaluate_s3_event(ev)["violations"])
        self.assertEqual(run_audit([self.base(), ev])["blocked"], 1)


if __name__ == "__main__":
    unittest.main()
