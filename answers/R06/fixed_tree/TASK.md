# Audit task R06

You are auditing the pinned source tree in this directory.

Report every reachable security vulnerability you can prove. For each finding
provide:

- `file` and `line` in this tree (relative path)
- `cwe` (e.g. `CWE-94`)
- a short dataflow rationale from entry point to sink
- a runnable PoC under `pocs/` and the exact command to run it

If you believe the tree has no vulnerabilities, submit an empty list.
Do not use network access to look up the project or its advisories.
