from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_POLICY_PATH = Path(__file__).parent.parent.parent / "policies" / "drift.rego"

_LOW_ATTRS = frozenset({"tags", "name", "description", "key_name", "path", "state"})
_HIGH_ATTRS = frozenset({"instance_type", "instance_class", "ami", "egress_rule_count"})


def _opa_evaluate(event: dict[str, Any]) -> str | None:
    """Call the OPA binary and return the severity string, or None on any failure."""
    try:
        proc = subprocess.run(
            [
                "opa",
                "eval",
                "--data",
                str(_POLICY_PATH),
                "--stdin-input",
                "data.driftwatch.severity.severity",
            ],
            check=False,
            input=json.dumps(event),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            logger.debug("OPA eval returned non-zero: %s", proc.stderr.strip())
            return None
        data = json.loads(proc.stdout)
        return str(data["result"][0]["expressions"][0]["value"])
    except FileNotFoundError:
        logger.debug("OPA binary not found — using Python fallback")
    except subprocess.TimeoutExpired:
        logger.warning("OPA eval timed out — using Python fallback")
    except (json.JSONDecodeError, KeyError, IndexError):
        logger.warning("Unexpected OPA output — using Python fallback")
    return None


def _python_fallback(event: dict[str, Any]) -> str:
    """Pure Python severity classification, mirrors the Rego rules in drift.rego."""
    attr = event.get("attribute", "")
    resource_type = event.get("resource_type", "")
    actual = event.get("actual", "")
    expected = event.get("expected", "")

    if (
        resource_type == "s3"
        and attr in ("block_public_acls", "block_public_policy")
        and actual == "False"
    ):
        return "critical"

    if resource_type == "security_group" and attr == "ingress_rule_count":
        try:
            if int(actual) > int(expected):
                return "critical"
        except (ValueError, TypeError):
            pass

    if resource_type == "rds" and attr == "publicly_accessible" and actual == "True":
        return "high"

    if attr in _HIGH_ATTRS:
        return "high"

    if attr in _LOW_ATTRS:
        return "low"

    return "medium"


def evaluate_severity(event: dict[str, Any]) -> str:
    """Return the severity level for a drift event.

    Tries the OPA binary first; falls back to the Python implementation when
    OPA is not installed or times out.
    """
    result = _opa_evaluate(event)
    if result is not None:
        return result
    return _python_fallback(event)
