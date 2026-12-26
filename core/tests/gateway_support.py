"""Shared expectations for the deploy/gateway examples (see test_gateway_*.py)."""

from __future__ import annotations

from pathlib import Path

GATEWAY_DIR = Path(__file__).resolve().parents[2] / "deploy" / "gateway"

# The agent endpoints in athena/api/routers/nodes.py, with the one method each takes.
AGENT_ROUTES: dict[str, str] = {
    "/api/v1/nodes/enrol": "POST",
    "/api/v1/nodes/tasks": "GET",
    "/api/v1/nodes/results": "POST",
    "/api/v1/nodes/grant-results": "POST",
    "/api/v1/nodes/grant-revocations": "GET",
}

# Core paths that must never be reachable through the gateway.
REFUSED_PATHS = [
    "/api/v1",
    "/api/v1/",
    "/api/v1/findings",
    "/api/v1/nodes",
    "/api/v1/nodes/",
    "/api/v1/nodes/enrol-token",
    "/api/v1/nodes/tasks/",
    "/api/v1/nodes/tasks/extra",
    "/api/v1/auth/login",
    "/api/v1/auth/bootstrap",
    "/api/v1/events",
    "/api/v1//findings",
    "/api/v1/%66indings",
    "/api/v1/nodes/tasks/../../findings",
    "/api/v1/nodes/enrol/%2e%2e/enrol-token",
    "/api/v1/./findings",
    "/api/v1/nodes/%2e/../findings",
]

# Traversal that normalises *into* an allowlisted path. The gateway may route it
# to core, but only as the literal allowlisted path, never as the raw form.
NORMALISES_TO_AGENT_PATH = {
    "/api/v1/findings/..%2Fnodes/tasks": "/api/v1/nodes/tasks",
    "/api/v1/findings/../nodes/tasks": "/api/v1/nodes/tasks",
}

# Paths that belong to the dashboard.
DASHBOARD_PATHS = ["/", "/login", "/nodes", "/api/findings", "/api/events", "/_nuxt/app.js"]
