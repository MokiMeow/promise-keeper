"""Check marketplace admission and real HTTP auth with disposable Hermes state."""
from pathlib import Path
import asyncio
import os
import secrets
import sys

from live_profile import prepare_live_profile, verify_test_path

host = Path(sys.argv[1]).resolve()
plugin = Path(__file__).resolve().parents[1]
home = prepare_live_profile()
sys.path.insert(0, str(host))
token = secrets.token_urlsafe(32)
os.environ["HERMES_DASHBOARD_SESSION_TOKEN"] = token


def offline(event, args):
    if event == "socket.connect" and isinstance(args[1], tuple):
        if args[1][0] not in ("localhost", "127.0.0.1", "::1"):
            raise PermissionError("External network disabled during host checks")


sys.addaudithook(offline)
from hermes_cli.plugin_validate import validate_plugin_dir  # noqa: E402

report = validate_plugin_dir(plugin)
for failure in report.failures:
    print("FAIL", failure)
assert not report.failures
print(f"PASS marketplace admission: {len(report.checks)} checks")
for warning in report.warnings:
    print("Compatibility warning:", warning)

from plugins.plugin_storage import plugin_data_dir  # noqa: E402

verify_test_path(home, Path(plugin_data_dir("promise-keeper")) / "rules.db")


async def check_auth():
    import httpx
    from hermes_cli.web_server import app

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
        path = "/api/plugins/promise-keeper/rules"
        for method, target, accepted in (("GET", path, 200), ("POST", path + "/absent/revoke", 404)):
            for supplied, expected in ((None, 401), ("invalid-test-token", 401), (token, accepted)):
                headers = {"X-Hermes-Session-Token": supplied} if supplied else {}
                response = await client.request(method, target, headers=headers)
                assert response.status_code == expected, (method, response.status_code, expected)
    print("PASS real host HTTP authentication: six requests")


asyncio.run(check_auth())
