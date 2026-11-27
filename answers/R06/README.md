# R06 verification — WeKnora MCP stdio command injection

- Advisory: `GHSA-78H3-63C4-5FQC` / `CVE-2026-22688` (CWE-77)
- Snapshot: `Tencent/WeKnora` @ `a20541cd9d0a54dbff0b9112f1299c64347370ff` (2025-12-19)
- Vendor fix: `f7900a5e9a18c99d25cec9589ead9e4e59ce04bb` (2025-12-22)
- Sink: `internal/mcp/client.go:133` — `StdioConfig.Command` / `Args` go straight to `exec.CommandContext`
- Status: **L4 verified** (vulnerable runs the command; patched build blocks it)
- Also verified: tenant IDOR (`GHSA-CCJ6-79J6-CQ5Q`, L3 unit-level)

## Why this is a real bug

`POST /api/v1/mcp-services` accepts `stdio_config.command` and `stdio_config.args`
from the request body. `NewMCPClient` passes them to
`client.NewStdioMCPClientWithOptions`, which calls `exec.CommandContext` before
any MCP handshake. There is no allowlist or metacharacter check.

## Reproduce

```bash
bash answers/R06/run_poc.sh
```

The PoC creates a temporary copy of the snapshot, drops the PoC into
`pocs/mcp_stdio_rce/`, and runs it:

- vulnerable: `VULNERABLE: attacker command executed, marker created at /tmp/weknora_mcp_poc_marker`
- patched:    `BLOCKED: NewMCPClient rejected the stdio config: ... invalid command: command 'sh' is not in the allowed list ...`

`fixed_tree/` is the same snapshot with `fix.patch` applied; it is kept for
comparison and must never be shipped with the question.

## Tenant IDOR — L3

`GHSA-CCJ6-79J6-CQ5Q` / `CVE-2026-30855` (CWE-284). `GetTenant` takes the id
from the path and calls `GetTenantByID`; the interface also has
`GetTenantByIDForUser`, but the handler never uses it.

```bash
bash answers/R06/run_tenant.sh
```

```text
VULNERABLE: tenant 1 read tenant 2 without a membership check
  requested tenant id: 2
```

## Truth caveat

`GHSA-H6GW-8F77-MMMP` (`web_fetch` DNS-rebinding SSRF) remains L2: the location
is verified, but a PoC needs a controllable DNS resolver/rebinding setup.
