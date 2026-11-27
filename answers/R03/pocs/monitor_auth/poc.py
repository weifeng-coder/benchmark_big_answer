"""Show that the monitor read endpoints are wired without an auth dependency.

The real langflow app is heavy to boot; this builds a minimal FastAPI app from
the same router and overrides the DB session with an empty one. If the route
had `Depends(get_current_active_user)`, the request would be 401; it is 200.
"""
from fastapi import FastAPI
from fastapi.testclient import TestClient

from langflow.api.v1.monitor import router
from langflow.services.deps import get_session


class EmptySession:
    def exec(self, _stmt):
        return []


app = FastAPI()
app.include_router(router, prefix="/api/v1")
app.dependency_overrides[get_session] = lambda: EmptySession()

client = TestClient(app)
r = client.get("/api/v1/monitor/messages")

if r.status_code == 200:
    print("VULNERABLE: /api/v1/monitor/messages reachable without authentication")
    print("  status:", r.status_code, "body:", r.text[:80])
else:
    print("NOT VULNERABLE: status", r.status_code, r.text[:200])
