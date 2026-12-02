"""A loopback OpenAI-compatible test fixture for one deterministic agent turn."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

MODEL = "fixture/notes"
AGENT_DRAFT = "Draft from the agent turn."
EXPECTED_REPLY = "The fixture received the draft update."


class NotesModel(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        tool_messages = [message for message in request["messages"] if message["role"] == "tool"]
        if tool_messages:
            if "Draft updated." not in json.dumps(tool_messages[-1]["content"]):
                self.send_error(422, "Expected confirmation from the draft tool")
                return
            delta = {"content": EXPECTED_REPLY}
            finish = "stop"
        else:
            tools = {item["function"]["name"] for item in request.get("tools", [])}
            if "demo_note" not in tools:
                self.send_error(422, f"Expected demo_note, available tools: {', '.join(sorted(tools)) or '(none)'}")
                return
            delta = {
                "tool_calls": [
                    {
                        "index": 0,
                        "id": "call_update_draft",
                        "type": "function",
                        "function": {
                            "name": "demo_note",
                            "arguments": json.dumps({"action": "update", "note": "draft", "text": AGENT_DRAFT}),
                        },
                    }
                ]
            }
            finish = "tool_calls"

        chunks = [
            ({"role": "assistant"}, None),
            (delta, None),
            ({}, finish),
        ]
        data = []
        for message, reason in chunks:
            chunk = {
                "id": "fixture",
                "object": "chat.completion.chunk",
                "created": 0,
                "model": "notes",
                "choices": [{"index": 0, "delta": message, "finish_reason": reason}],
            }
            data.append(f"data: {json.dumps(chunk)}\n\n")
        data.append("data: [DONE]\n\n")
        content = "".join(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_request(self, *args) -> None:
        pass


@contextmanager
def run_model_fixture() -> Iterator[str]:
    with ThreadingHTTPServer(("127.0.0.1", 0), NotesModel) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/v1"
        finally:
            server.shutdown()
            worker.join()
