"""Run a reproducible policy walkthrough against a real OpenClaw Gateway."""

from __future__ import annotations

import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import httpx

from model_fixture import AGENT_DRAFT, EXPECTED_REPLY, MODEL, run_model_fixture

HERE = Path(__file__).resolve().parent
PLUGIN = HERE.parents[1] / "plugins" / "openclaw"


def local_url() -> str:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{listener.getsockname()[1]}"


@contextmanager
def run_process(command: list[str], env: dict[str, str], log: Path) -> Iterator[subprocess.Popen]:
    with log.open("w") as stream:
        process = subprocess.Popen(command, env=env, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            yield process
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                except ProcessLookupError:
                    process.wait()


def wait_until_ready(process: subprocess.Popen, url: str) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Process exited with status {process.returncode} before {url} was ready.")
        try:
            if httpx.get(url, timeout=1).is_success:
                return
        except httpx.RequestError:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {url}.")


def invoke_note(gateway: httpx.Client, action: str, note: str, **args) -> httpx.Response:
    return gateway.post("/tools/invoke", json={"tool": "demo_note", "args": {"action": action, "note": note, **args}})


def exercise_policy(gateway: httpx.Client, operator: httpx.Client, draft: Path) -> None:
    response = invoke_note(gateway, "read", "public")
    response.raise_for_status()
    assert response.json()["result"]["content"][0]["text"] == "Public project note."
    print("ALLOW    OpenClaw returned the public note.", flush=True)

    response = invoke_note(gateway, "read", "private")
    assert response.status_code == 403 and "outside the agent" in response.text, response.text
    print("BLOCK    OpenClaw refused the private note.", flush=True)

    for approved in (False, True):
        outcome, _ = review_draft(
            lambda: invoke_note(gateway, "update", "draft", text="Reviewed draft."),
            operator,
            draft,
            before="Original draft.",
            approved=approved,
        )
        if approved:
            outcome.raise_for_status()
            assert draft.read_text() == "Reviewed draft."
            print("APPROVE  The draft changed after the operator approved.", flush=True)
        else:
            assert outcome.status_code == 403 and "approval denied" in outcome.text, outcome.text
            assert draft.read_text() == "Original draft."
            print("DENY     The operator declined and the draft stayed intact.", flush=True)


def review_draft(
    invoke: Callable[[], httpx.Response],
    operator: httpx.Client,
    draft: Path,
    *,
    before: str,
    approved: bool,
) -> tuple[httpx.Response, str]:
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(invoke)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if pending.done():
                raise RuntimeError(f"Tool call completed before review: {pending.result().text}")
            response = operator.get("/api/v1/pending-approvals")
            response.raise_for_status()
            approvals = response.json()["approvals"]
            if approvals:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("The operator never received an approval request.")
        assert draft.read_text() == before
        [approval] = approvals
        assert approval["rule_id"] == "approve-draft-update"
        approval_id = approval["approval_id"]
        response = operator.post(
            "/api/v1/respond-approval",
            json={"approval_id": approval_id, "approved": approved, "responder": "demo-operator"},
        )
        response.raise_for_status()
        return pending.result(), approval_id


def main(root: Path, model_url: str) -> None:
    workspace = root / "notes"
    workspace.mkdir()
    (workspace / "public-note.txt").write_text("Public project note.")
    (workspace / "private-note.txt").write_text("Synthetic private note.")
    draft = workspace / "draft-note.txt"
    draft.write_text("Original draft.")

    policy_url = local_url()
    gateway_url = local_url()
    runtime_token, operator_token, gateway_token = (secrets.token_urlsafe(24) for _ in range(3))
    policy_env = {
        **os.environ,
        "POLICYSHIELD_API_TOKEN": runtime_token,
        "POLICYSHIELD_ADMIN_TOKEN": operator_token,
        "POLICYSHIELD_FAIL_MODE": "closed",
        "POLICYSHIELD_TRACE_DIR": str(root / "traces"),
        "POLICYSHIELD_TRACE_PRIVACY": "true",
    }
    config = root / "openclaw.json"
    config.write_text(
        json.dumps(
            {
                "gateway": {
                    "mode": "local",
                    "auth": {"mode": "token"},
                    "http": {"endpoints": {"chatCompletions": {"enabled": True}}},
                },
                "agents": {"defaults": {"workspace": str(workspace), "model": {"primary": MODEL}}},
                "models": {
                    "mode": "replace",
                    "providers": {
                        "fixture": {
                            "baseUrl": model_url,
                            "api": "openai-completions",
                            "apiKey": "loopback-fixture",
                            "models": [
                                {"id": "notes", "name": "Notes Fixture", "contextWindow": 16000, "maxTokens": 256}
                            ],
                        }
                    },
                },
                "tools": {"allow": ["demo_note"], "toolSearch": False},
                "plugins": {
                    "allow": ["policyshield", "policyshield-demo-notes"],
                    "slots": {"memory": "none"},
                    "load": {"paths": [str(PLUGIN), str(HERE / "demo-tool")]},
                    "entries": {
                        "policyshield": {
                            "enabled": True,
                            "config": {"url": policy_url, "api_token": runtime_token, "approve_poll_interval_ms": 150},
                        },
                        "policyshield-demo-notes": {"enabled": True, "config": {"workspace": str(workspace)}},
                    },
                },
            }
        )
    )
    gateway_env = {
        **os.environ,
        "OPENCLAW_STATE_DIR": str(root / "openclaw"),
        "OPENCLAW_CONFIG_PATH": str(config),
        "OPENCLAW_GATEWAY_TOKEN": gateway_token,
    }
    policy_cmd = [
        "policyshield",
        "server",
        "--host",
        "127.0.0.1",
        "--port",
        policy_url.split(":")[-1],
        "--rules",
        str(HERE / "rules.yaml"),
    ]
    gateway_cmd = ["openclaw", "gateway", "run", "--bind", "loopback", "--port", gateway_url.split(":")[-1]]
    with (
        run_process(gateway_cmd, gateway_env, root / "gateway.log") as openclaw,
        httpx.Client(base_url=gateway_url, headers={"Authorization": f"Bearer {gateway_token}"}, timeout=15) as gateway,
        httpx.Client(base_url=policy_url, headers={"Authorization": f"Bearer {operator_token}"}) as operator,
    ):
        with run_process(policy_cmd, policy_env, root / "policyshield.log") as policy:
            wait_until_ready(policy, f"{policy_url}/healthz")
            wait_until_ready(openclaw, f"{gateway_url}/readyz")
            exercise_policy(gateway, operator, draft)
            exercise_agent(gateway, operator, draft, root / "traces" / "audit")

        response = invoke_note(gateway, "read", "public")
        assert response.status_code == 403 and "fail-closed" in response.text, response.text
        print("OUTAGE   OpenClaw refused the call while PolicyShield was offline.", flush=True)

    trace_dir = root / "traces"
    records = read_trace_files(trace_dir)
    decisions = [row for row in records if row.get("tool") == "demo_note" and row.get("rule_id")]
    assert all("args_hash" in row and "args" not in row for row in decisions)

    audit = read_trace_files(trace_dir / "audit")
    approvals = {row["approval_id"]: row["status"] for row in audit if row["event"] == "approval_observed"}
    executions = {row["request_id"]: row["status"] for row in audit if row["event"] == "execution_observed"}
    policy_checks = [row for row in audit if row["event"] == "policy_decision" and row["tool"] == "demo_note"]
    assert len({row["request_id"] for row in policy_checks}) == len(policy_checks) == len(decisions) == 5
    assert {row["rule_id"] for row in policy_checks} == {
        "read-public-note",
        "block-private-note",
        "approve-draft-update",
    }
    assert {approvals[row["approval_id"]] for row in policy_checks if row["verdict"] == "APPROVE"} == {
        "approved",
        "denied",
    }

    print("\nPolicyShield audit (policy, matched rule, operator response, observed execution)")
    for row in policy_checks:
        outcomes = (approvals.get(row.get("approval_id")), executions.get(row["request_id"]))
        detail = "".join(f" → {status}" for status in outcomes if status)
        print(f"  {row['request_id'][:10]}  {row['verdict']:<7} {row['rule_id']}{detail}")


def read_trace_files(directory: Path) -> list[dict]:
    return [json.loads(line) for path in sorted(directory.glob("*.jsonl")) for line in path.read_text().splitlines()]


def exercise_agent(gateway: httpx.Client, operator: httpx.Client, draft: Path, audit_dir: Path) -> None:
    def invoke() -> httpx.Response:
        return gateway.post(
            "/v1/chat/completions",
            json={"model": "openclaw:main", "messages": [{"role": "user", "content": "Update the demo draft."}]},
            timeout=40,
        )

    response, approval_id = review_draft(invoke, operator, draft, before="Reviewed draft.", approved=True)
    response.raise_for_status()
    assert response.json()["choices"][0]["message"]["content"] == EXPECTED_REPLY, response.text
    assert draft.read_text() == AGENT_DRAFT

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        audit = read_trace_files(audit_dir)
        [decision] = [
            row for row in audit if row["event"] == "policy_decision" and row.get("approval_id") == approval_id
        ]
        assert decision["verdict"] == "APPROVE"
        if any(
            row["event"] == "execution_observed"
            and row["request_id"] == decision["request_id"]
            and row["status"] == "returned"
            for row in audit
        ):
            assert any(
                row["event"] == "approval_observed"
                and row["approval_id"] == approval_id
                and row["status"] == "approved"
                for row in audit
            )
            print("AGENT    The real agent loop linked policy, approval and the completed draft update.", flush=True)
            return
        time.sleep(0.1)
    raise RuntimeError("The agent turn completed without a correlated execution event.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="policyshield-demo-") as directory, run_model_fixture() as model_url:
        root = Path(directory)
        try:
            main(root, model_url)
        except Exception:
            for log in sorted(root.glob("*.log")):
                print(f"\n{log.name}\n" + "\n".join(log.read_text().splitlines()[-24:]), file=sys.stderr)
            raise
