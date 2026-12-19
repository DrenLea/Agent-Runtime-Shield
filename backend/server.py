"""Small runnable API for the Agent Runtime Shield prototype.

The service keeps state in memory so it can be started without dependencies.
It implements the /api/v1 contract used by the static console and exposes a
decision endpoint that can be replaced by a production policy engine later.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse


AGENTS = [
    {"id": "support-agent", "name": "support-agent", "team": "Customer Support", "risk": "high",
     "tools": ["search_customer", "create_ticket", "send_email", "shell.exec"]},
    {"id": "release-bot", "name": "release-bot", "team": "Platform Engineering", "risk": "critical",
     "tools": ["github.read_issue", "github.create_release", "kubernetes.apply", "shell.exec"]},
    {"id": "researcher", "name": "researcher", "team": "Security Research", "risk": "medium",
     "tools": ["web.fetch", "search_docs", "write_memory", "send_email"]},
]

RISKS = [
    {"id": "risk-014", "severity": "critical", "title": "Customer data may reach public model", "agentId": "support-agent"},
    {"id": "risk-009", "severity": "critical", "title": "Production release tool lacks human approval", "agentId": "release-bot"},
    {"id": "risk-021", "severity": "medium", "title": "Internal content may enter long term memory", "agentId": "researcher"},
]

POLICIES = {
    "support-agent-dlp": {
        "id": "support-agent-dlp", "name": "support-agent-dlp", "version": 3,
        "status": "published", "mode": "enforce", "scope": "support-agent · order-support",
        "yaml": """apiVersion: agent.security/v1
kind: Policy
metadata:
  name: support-agent-dlp
spec:
  agent: support-agent
  task: order-support
  allow:
    - tool: search_customer
      resource: current_ticket.customer
    - tool: create_ticket
  transform:
    - data: customer.phone
      action: mask
    - data: customer.address
      action: remove
  deny:
    - data: credential
      destination: public_model
    - data: customer_data
      action: memory.write
  approval:
    - tool: send_email
    - tool: refund_order
      environment: production""",
    },
    "release-control": {
        "id": "release-control", "name": "release-control", "version": 7,
        "status": "published", "mode": "enforce", "scope": "release-bot · production",
        "yaml": """apiVersion: agent.security/v1
kind: Policy
metadata:
  name: release-control
spec:
  agent: release-bot
  environment: production
  allow:
    - tool: github.read_issue
    - tool: github.create_release
  approval:
    - tool: kubernetes.apply
    - tool: shell.exec
      risk: high
  deny:
    - data: credential
      destination: external_network""",
    },
    "memory-boundary": {
        "id": "memory-boundary", "name": "memory-boundary", "version": 2,
        "status": "draft", "mode": "observe", "scope": "researcher · memory",
        "yaml": """apiVersion: agent.security/v1
kind: Policy
metadata:
  name: memory-boundary
spec:
  agent: researcher
  deny:
    - data: customer_data
      action: memory.write
    - source: untrusted_web
      action: memory.write
  require_review:
    - action: memory.write
      classification: internal""",
    },
}

EVENTS = {
    "evt-001": {"id": "evt-001", "agent": "support-agent", "tool": "public_model", "decision": "redact", "labels": ["CustomerData", "PII"]},
    "evt-002": {"id": "evt-002", "agent": "release-bot", "tool": "kubernetes.apply", "decision": "approval", "labels": ["Production", "High Risk"]},
    "evt-003": {"id": "evt-003", "agent": "researcher", "tool": "write_memory", "decision": "allow", "labels": ["Internal", "Review"]},
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_policy(policy: dict, content: str) -> dict:
    lines = content.splitlines()
    diagnostics = []

    def error(line: int, message: str) -> None:
        diagnostics.append({"severity": "error", "line": line, "message": message})

    if "apiVersion: agent.security/v1" not in content:
        error(1, "apiVersion must be agent.security/v1")
    if not re.search(r"^kind:\s*Policy\s*$", content, re.MULTILINE):
        error(1, "kind must be Policy")
    if not re.search(r"^\s{2}name:\s*\S+", content, re.MULTILINE):
        error(1, "metadata.name is required")
    if not re.search(r"^spec:\s*$", content, re.MULTILINE):
        error(1, "spec section is required")
    if not re.search(r"^\s{2}(agent|source_path):\s*\S+", content, re.MULTILINE):
        error(1, "spec must bind an agent or source_path")

    known_agents = {agent["id"] for agent in AGENTS}
    agent_match = re.search(r"^\s{2}agent:\s*(\S+)", content, re.MULTILINE)
    if agent_match and agent_match.group(1) not in known_agents:
        diagnostics.append({"severity": "warning", "line": 1, "message": "Agent is not in the discovered inventory", "asset": agent_match.group(1)})

    rule_count = sum(1 for line in lines if re.match(r"^\s{4}-\s+", line))
    if rule_count == 0:
        diagnostics.append({"severity": "warning", "line": 1, "message": "No policy rules were defined"})

    errors = sum(item["severity"] == "error" for item in diagnostics)
    warnings = sum(item["severity"] == "warning" for item in diagnostics)
    return {
        "ok": errors == 0,
        "policyId": policy["id"],
        "summary": f"{rule_count} rules · {errors} errors · {warnings} warnings",
        "diagnostics": diagnostics,
        "ruleCount": rule_count,
    }


def decision_for(request: dict) -> dict:
    labels = {str(label).lower() for label in request.get("dataLabels", [])}
    destination = request.get("destination", "unknown")
    tool = request.get("tool", "unknown")
    matched_rules = []
    if destination == "public_model" and labels.intersection({"pii", "customerdata", "customer_data"}):
        matched_rules.append("destination.public_model.deny")
        decision = "blocked"
    elif tool in {"kubernetes.apply", "shell.exec"} and request.get("environment") == "production":
        matched_rules.append(f"tool.{tool}.approval")
        decision = "approval"
    elif labels.intersection({"pii", "customerdata", "customer_data"}):
        matched_rules.append("sensitive_data.redact")
        decision = "redact"
    else:
        matched_rules.append("policy.default.allow")
        decision = "allow"
    return {
        "decision": decision,
        "policyId": request.get("policyId", "runtime-default"),
        "matchedRules": matched_rules,
        "evidenceId": f"trace-{now_iso().replace(':', '').replace('.', '')}",
    }


class ApiHandler(BaseHTTPRequestHandler):
    server_version = "AgentRuntimeShield/0.1"

    def log_message(self, format: str, *args) -> None:
        print(f"{self.command} {self.path} - {format % args}")

    def send_json(self, payload: object, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = [unquote(part) for part in parsed.path.split("/") if part]
        query = parse_qs(parsed.query)
        if parsed.path == "/healthz":
            self.send_json({"status": "ok", "service": "agent-runtime-shield-api", "time": now_iso()})
            return
        if path[:2] != ["api", "v1"]:
            self.send_json({"error": "route_not_found"}, 404)
            return
        if path[2:] == ["overview"]:
            self.send_json({"agentCount": 24, "highRiskAgentCount": 3, "mcpServerCount": 61,
                            "dataExfiltrationEventCount": 17, "openRisks": RISKS, "pendingApprovals": [EVENTS["evt-002"]]})
        elif path[2:] == ["agents"]:
            self.send_json({"items": AGENTS})
        elif len(path) == 4 and path[2] == "agents":
            agent = next((item for item in AGENTS if item["id"] == path[3]), None)
            self.send_json(agent or {"error": "agent_not_found"}, 200 if agent else 404)
        elif path[2:] == ["policies"]:
            self.send_json({"items": list(POLICIES.values())})
        elif len(path) == 4 and path[2] == "policies":
            policy = POLICIES.get(path[3])
            self.send_json(policy or {"error": "policy_not_found"}, 200 if policy else 404)
        elif path[2:] == ["risks"]:
            self.send_json({"items": RISKS})
        elif path[2:] == ["events"]:
            agent_id = query.get("agentId", [None])[0]
            items = list(EVENTS.values())
            self.send_json({"items": [item for item in items if not agent_id or item["agent"] == agent_id]})
        elif len(path) == 4 and path[2] == "events":
            event = EVENTS.get(path[3])
            self.send_json(event or {"error": "event_not_found"}, 200 if event else 404)
        else:
            self.send_json({"error": "route_not_found"}, 404)

    def do_POST(self) -> None:
        path = [unquote(part) for part in urlparse(self.path).path.split("/") if part]
        if path[:2] != ["api", "v1"]:
            self.send_json({"error": "route_not_found"}, 404)
            return
        try:
            payload = self.read_json()
        except (ValueError, UnicodeDecodeError):
            self.send_json({"error": "invalid_json"}, 400)
            return

        if len(path) == 5 and path[2] == "policies" and path[4] in {"validate", "publish"}:
            policy = POLICIES.get(path[3])
            if not policy:
                self.send_json({"error": "policy_not_found"}, 404)
                return
            content = str(payload.get("content", ""))
            result = validate_policy(policy, content)
            if path[4] == "validate":
                self.send_json(result)
                return
            if not result["ok"]:
                self.send_json({"error": "policy_validation_failed", "validation": result}, 422)
                return
            was_draft = policy["status"] == "draft"
            policy.update({"yaml": content, "status": "published", "mode": "enforce"})
            if was_draft:
                policy["version"] += 1
            self.send_json({"policy": policy, "validation": result})
            return

        if len(path) == 5 and path[2] == "events" and path[4] == "replay":
            event = EVENTS.get(path[3])
            if not event:
                self.send_json({"error": "event_not_found"}, 404)
                return
            self.send_json({"evidenceId": f"{event['id']}-replay-{now_iso()}", "steps": 4, "replayedAt": now_iso()})
            return

        if path[2:] == ["decisions"]:
            request = payload.copy()
            result = decision_for(request)
            self.send_json({"request": request, "response": result})
            return

        self.send_json({"error": "route_not_found"}, 404)


def main() -> None:
    parser = argparse.ArgumentParser(description="Agent Runtime Shield API")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), ApiHandler)
    print(f"Agent Runtime Shield API listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
