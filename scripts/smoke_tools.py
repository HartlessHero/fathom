"""Drive every fathom tool through a real MCP client against the stub console.

WHAT THIS PROVES, AND WHAT IT DOES NOT. It proves the whole path from an MCP
client call to a formatted answer: argument handling, the HTTP request fathom
builds, the parse, and the text returned to the model. It does NOT prove the real
hub answers the same way. That is scripts/live_check.py.

    .venv/bin/python scripts/smoke_tools.py
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "server.py"
STUB = ROOT / "scripts" / "stub_console.py"

# name -> arguments. Every tool fathom exposes must appear here; a tool missing
# from this list is a tool nobody has ever called.
CALLS: dict[str, dict] = {
    "list_episodes": {"hours": 24, "limit": 5},
    "list_detections": {"hours": 24, "limit": 5},
    "get_episode_evidence": {"episode_id": "ep_0000000000a1"},
    "hunt_flows": {"host": "192.0.2.10", "hours": 24, "limit": 5},
    "get_host": {"addr": "192.0.2.10"},
    "query_zeek": {"log": "dns", "hours": 24, "limit": 5},
    "top_talkers": {"hours": 24, "limit": 5},
    "dns_names": {"hours": 24, "limit": 5},
    "alert_audit": {"hours": 24, "limit": 5},
    "propose_block": {
        "host": "203.0.113.9",
        "reason": "steady beacon at a fixed interval with near zero payload",
        "evidence": "ep_0000000000a1",
        "ttl_minutes": 60,
    },
}


def start_stub() -> tuple[subprocess.Popen, str]:
    proc = subprocess.Popen(
        [sys.executable, str(STUB), "--port", "0"],
        stdout=subprocess.PIPE,
        text=True,
    )
    line = proc.stdout.readline() if proc.stdout else ""
    for token in line.replace(",", " ").split():
        if token.startswith("http://"):
            return proc, token.rstrip("/")
    proc.kill()
    raise RuntimeError(f"the stub did not report an address: {line!r}")


async def run(base: str) -> int:
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(SERVER)],
        env={**os.environ, "WEIRVERN_API_URL": base, "WEIRVERN_TOKEN": "stub-token"},
    )
    failures: list[str] = []
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listed = sorted(tool.name for tool in (await session.list_tools()).tools)
            if set(listed) != set(CALLS):
                failures.append(f"tool list mismatch: served {listed}")
            for name, arguments in CALLS.items():
                result = await session.call_tool(name, arguments)
                text = " ".join(
                    getattr(block, "text", "") for block in (result.content or [])
                ).strip()
                if not text:
                    failures.append(f"{name}: answered with nothing")
                elif "fathom could not complete" in text or "fathom could not file" in text:
                    failures.append(f"{name}: {text[:200]}")
                else:
                    print(f"  ok  {name:24s} {text.splitlines()[0][:88]}")
    if failures:
        print("FAILURES:")
        for failure in failures:
            print("  " + failure)
        return 1
    print(f"all {len(CALLS)} tools answered")
    return 0


def main() -> int:
    proc, base = start_stub()
    try:
        return asyncio.run(run(base))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
