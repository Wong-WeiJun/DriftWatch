"""Tests for app.services.policy_engine."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import MagicMock, patch

from app.services.policy_engine import _python_fallback, evaluate_severity

# ---------------------------------------------------------------------------
# _python_fallback — exhaustive coverage of every branch in the Rego policy
# ---------------------------------------------------------------------------


class TestPythonFallback:
    def test_critical_s3_block_public_acls_removed(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "s3",
                    "attribute": "block_public_acls",
                    "actual": "False",
                    "expected": "True",
                }
            )
            == "critical"
        )

    def test_critical_s3_block_public_policy_removed(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "s3",
                    "attribute": "block_public_policy",
                    "actual": "False",
                    "expected": "True",
                }
            )
            == "critical"
        )

    def test_not_critical_s3_when_still_blocked(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "s3",
                    "attribute": "block_public_acls",
                    "actual": "True",
                    "expected": "False",
                }
            )
            != "critical"
        )

    def test_critical_sg_ingress_count_increased(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "security_group",
                    "attribute": "ingress_rule_count",
                    "actual": "3",
                    "expected": "1",
                }
            )
            == "critical"
        )

    def test_not_critical_sg_ingress_count_decreased(self):
        result = _python_fallback(
            {
                "resource_type": "security_group",
                "attribute": "ingress_rule_count",
                "actual": "1",
                "expected": "3",
            }
        )
        assert result != "critical"

    def test_not_critical_sg_ingress_count_unchanged(self):
        result = _python_fallback(
            {
                "resource_type": "security_group",
                "attribute": "ingress_rule_count",
                "actual": "2",
                "expected": "2",
            }
        )
        assert result != "critical"

    def test_critical_sg_handles_bad_count_gracefully(self):
        result = _python_fallback(
            {
                "resource_type": "security_group",
                "attribute": "ingress_rule_count",
                "actual": "not-a-number",
                "expected": "1",
            }
        )
        assert result in ("medium", "high", "low", "critical")

    def test_high_rds_publicly_accessible(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "rds",
                    "attribute": "publicly_accessible",
                    "actual": "True",
                    "expected": "False",
                }
            )
            == "high"
        )

    def test_not_high_rds_set_to_private(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "rds",
                    "attribute": "publicly_accessible",
                    "actual": "False",
                    "expected": "True",
                }
            )
            != "high"
        )

    def test_high_instance_type(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "ec2",
                    "attribute": "instance_type",
                    "actual": "t3.large",
                    "expected": "t3.micro",
                }
            )
            == "high"
        )

    def test_high_instance_class(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "rds",
                    "attribute": "instance_class",
                    "actual": "db.r5.large",
                    "expected": "db.t3.micro",
                }
            )
            == "high"
        )

    def test_high_ami(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "ec2",
                    "attribute": "ami",
                    "actual": "ami-new",
                    "expected": "ami-old",
                }
            )
            == "high"
        )

    def test_high_egress_rule_count(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "security_group",
                    "attribute": "egress_rule_count",
                    "actual": "5",
                    "expected": "1",
                }
            )
            == "high"
        )

    def test_low_tags(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "ec2",
                    "attribute": "tags",
                    "actual": '{"env":"staging"}',
                    "expected": '{"env":"prod"}',
                }
            )
            == "low"
        )

    def test_low_description(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "security_group",
                    "attribute": "description",
                    "actual": "new",
                    "expected": "old",
                }
            )
            == "low"
        )

    def test_medium_default(self):
        assert (
            _python_fallback(
                {
                    "resource_type": "ec2",
                    "attribute": "subnet_id",
                    "actual": "subnet-new",
                    "expected": "subnet-old",
                }
            )
            == "medium"
        )


# ---------------------------------------------------------------------------
# evaluate_severity — OPA path and fallback path
# ---------------------------------------------------------------------------


class TestEvaluateSeverity:
    def test_uses_opa_result_when_available(self):
        opa_output = json.dumps({"result": [{"expressions": [{"value": "critical"}]}]})
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = opa_output

        with patch("app.services.policy_engine.subprocess.run", return_value=mock_proc):
            result = evaluate_severity(
                {
                    "resource_type": "s3",
                    "attribute": "block_public_acls",
                    "actual": "False",
                    "expected": "True",
                }
            )

        assert result == "critical"

    def test_falls_back_when_opa_not_found(self):
        with patch(
            "app.services.policy_engine.subprocess.run",
            side_effect=FileNotFoundError,
        ):
            result = evaluate_severity(
                {
                    "resource_type": "s3",
                    "attribute": "block_public_acls",
                    "actual": "False",
                    "expected": "True",
                }
            )

        assert result == "critical"

    def test_falls_back_when_opa_times_out(self):
        with patch(
            "app.services.policy_engine.subprocess.run",
            side_effect=subprocess.TimeoutExpired("opa", 5),
        ):
            result = evaluate_severity(
                {
                    "resource_type": "ec2",
                    "attribute": "tags",
                    "actual": "x",
                    "expected": "y",
                }
            )

        assert result == "low"

    def test_falls_back_on_non_zero_return_code(self):
        mock_proc = MagicMock()
        mock_proc.returncode = 1
        mock_proc.stderr = "some opa error"

        with patch("app.services.policy_engine.subprocess.run", return_value=mock_proc):
            result = evaluate_severity(
                {
                    "resource_type": "ec2",
                    "attribute": "instance_type",
                    "actual": "t3.large",
                    "expected": "t3.micro",
                }
            )

        assert result == "high"
