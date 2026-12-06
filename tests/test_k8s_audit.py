import unittest
from nbrain_k8s_audit.validator import audit_pod_spec


class TestK8sSovereignAudit(unittest.TestCase):
    def test_compliant_vs_noncompliant_pod(self):
        good = {
            "metadata": {"labels": {"topology.kubernetes.io/region": "me-central2"}},
            "spec": {
                "automountServiceAccountToken": False,
                "containers": [{"name": "api", "image": "ghcr.io/nbrain-studio/nbrain-nlweb-mcp-apps:1.0.0", "securityContext": {"runAsNonRoot": True}}],
            },
        }
        self.assertTrue(audit_pod_spec(good)["compliant"])
        bad = {"spec": {"containers": [{"name": "x", "image": "nginx:latest"}]}}
        res = audit_pod_spec(bad)
        self.assertFalse(res["compliant"])
        self.assertGreaterEqual(len(res["violations"]), 3)


if __name__ == "__main__":
    unittest.main()
