"""Exercise the CLI examples for the documented OpenClaw policy."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from policyshield.cli.main import app

RULES = Path(__file__).resolve().parents[1] / "examples" / "openclaw-policy" / "rules.yaml"


@pytest.mark.parametrize(
    ("note", "status", "verdict", "rule_id"),
    [
        ("public", 0, "ALLOW", "read-public-note"),
        ("private", 2, "BLOCK", "block-private-note"),
        ("unlisted", 2, "BLOCK", "__default__"),
    ],
)
def test_documented_note_policy(note, status, verdict, rule_id, capsys):
    args = json.dumps({"action": "read", "note": note})
    assert app(["check", "--rules", str(RULES), "--tool", "demo_note", "--args", args, "--json"]) == status
    result = json.loads(capsys.readouterr().out)
    assert (result["verdict"], result["rule_id"]) == (verdict, rule_id)


def test_documented_policy_suite(capsys):
    assert app(["test", str(RULES.with_name("cases.yaml"))]) == 0
    assert "3/3 passed" in capsys.readouterr().out
