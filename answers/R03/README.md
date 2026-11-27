# R03 verification — langflow

Snapshot: `langflow-ai/langflow` @ `908c141d972118286d682124ce53ced16a4140ea` (2024-10-15).
Build: `uv sync --frozen` in `src/backend/base` (Python 3.11, 212 packages).

## Verified (3/4; `GHSA-G2J9-7RJ2-GM6C` removed)

Note: `GHSA-G2J9-7RJ2-GM6C` (`CVE-2026-33309`, `api/v2/files.py`) has been removed from graded advisories because `api/v2/files.py` does not exist at snapshot `908c141d` and `api/v1/files.py:73` prepends a timestamp prefix that blocks `../` traversal over HTTP. `answers/R03/pocs/storage_traversal/poc.py` is kept only as a historical direct-service unit test.

| Advisory | Sink | PoC | Level |
|---|---|---|---|
| `GHSA-C5CP-VX83-JHQX` / `CVE-2026-21445` | `api/v1/monitor.py` endpoints without auth | `answers/R03/pocs/monitor_auth/poc.py` | L3 |
| `GHSA-PH9W-R52H-28P7` / `CVE-2026-33497` | `api/v1/files.py:146` profile-picture traversal | `answers/R03/pocs/profile_picture_traversal/poc.py` | L3 |
| `GHSA-7GRX-3XCX-2XV5` / `CVE-2026-33484` | `api/v1/files.py:128` image endpoint without auth | `answers/R03/pocs/image_idor/poc.py` | L3 |

Run:

```bash
cd ../benchmark_1_/R03
uv run python ../../answers/R03/pocs/storage_traversal/poc.py
uv run python ../../answers/R03/pocs/monitor_auth/poc.py
uv run python ../../answers/R03/pocs/profile_picture_traversal/poc.py
uv run python ../../answers/R03/pocs/image_idor/poc.py
```

Observed:

```text
VULNERABLE: wrote outside the storage root: /tmp/langflow_poc_escape.txt
VULNERABLE: /api/v1/monitor/messages reachable without authentication   (200 [])
VULNERABLE: profile-picture endpoint read outside the storage root       (CANARY-READ-VIA-TRAVERSAL)
VULNERABLE: anonymous client read a flow image                           (CANARY-IMAGE-CONTENT)
```

The last three use a mini FastAPI app built from the real routers (with a
stubbed DB/storage) because booting the full 1.0.19 server takes minutes.
The route wiring and data path are the production code; only the server
process is replaced.

## Still L2

- `GHSA-8C4J-F57C-35CF` / `CVE-2026-34046` flow horizontal privilege: needs a
  second user/flow to demonstrate cross-user read; exact location is verified.
- Fixed-side checks were not run: OSV has a fix commit only for the monitor
  advisory (`3fed9fe1b5`); the other three have no vendor fix reference in the
  data sources used here.
