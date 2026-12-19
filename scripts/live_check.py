"""Check fathom against a real Weirvern OS hub, once a credential exists.

  check_tools.py   is every defined tool registered?          no console needed
  smoke_tools.py   does each tool work against known shapes?   stub console
  live_check.py    does the real hub accept our token
                   and answer our questions?                   real hub

Configuration comes from the environment, never from this file:

    WEIRVERN_API_URL        the hub address, e.g. http://your-console.example.com:8080
    WEIRVERN_TOKEN_FILE     a file holding a token (viewer for reads; admin for propose_block)
    WEIRVERN_TOKEN          the token itself, alternative to the file
    WEIRVERN_CA_BUNDLE      optional, if the hub uses its own CA

Run it with the project's interpreter, from the project's directory:

    .venv/bin/python scripts/live_check.py
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "server.py"

# A DOCUMENTATION ADDRESS, deliberately. This files a real proposal in a real hub,
# so the host must be one nobody can mistake for live infrastructure. An operator
# should reject it afterwards.
PROBE_HOST = "192.0.2.10"
PROBE_REASON = (
    "fathom live check from the MCP client; RFC 5737 documentation address, "
    "no action needed, safe to reject"
)

# Ordered: the write first, because it is the only proof of the admin role.
CALLS: list[tuple[str, dict, bool]] = [
    ("propose_block", {"host": PROBE_HOST, "reason": PROBE_REASON,
                       "evidence": "live_check.py", "ttl_minutes": 15}, True),
    ("list_episodes", {"hours": 24, "limit": 5}, False),
    ("alert_audit", {"hours": 24, "limit": 5}, False),
    ("list_detections", {"hours": 24, "limit": 5}, False),
    ("top_talkers", {"hours": 24, "limit": 5}, False),
    ("dns_names", {"hours": 24, "limit": 5}, False),
    ("query_zeek", {"log": "dns", "hours": 24, "limit": 5}, False),
    # hunt_flows refuses an unfiltered call on purpose; give it a filter.
    ("hunt_flows", {"host": PROBE_HOST, "hours": 24, "limit": 5}, False),
    ("get_host", {"addr": PROBE_HOST}, False),
]


async def run() -> int:
    if not os.environ.get("WEIRVERN_API_URL"):
        print("WEIRVERN_API_URL is not set; point it at the hub first.")
        return 2
    params = StdioServerParameters(
        command=sys.executable,
        args=[str(SERVER)],
        env=dict(os.environ),
    )
    failures: list[str] = []
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listed = sorted(tool.name for tool in (await session.list_tools()).tools)
            print(f"tools served: {len(listed)}")
            # get_episode_evidence needs a real id: use the first episode if any.
            first_episode = None
            for name, arguments, _is_write in CALLS:
                result = await session.call_tool(name, arguments)
                text = " ".join(
                    getattr(block, "text", "") for block in (result.content or [])
                ).strip()
                failed = ("fathom could not complete" in text or "fathom could not file" in text
                          or not text)
                label = "ok " if not failed else "ERR"
                print(f"  {label} {name}")
                if failed:
                    failures.append(f"{name}: {text[:200]}")
                    print(f"      {text[:200]}")
                if name == "list_episodes" and not failed:
                    for line in text.splitlines():
                        if "[" in line and "ep_" in line:
                            first_episode = line.rsplit("[", 1)[-1].rstrip("]")
                            break
            if first_episode:
                result = await session.call_tool("get_episode_evidence",
                                                 {"episode_id": first_episode})
                text = " ".join(getattr(block, "text", "") for block in (result.content or [])).strip()
                failed = "fathom could not complete" in text or not text
                print(f"  {'ok ' if not failed else 'ERR'} get_episode_evidence ({first_episode})")
                if failed:
                    failures.append(f"get_episode_evidence: {text[:200]}")
            else:
                print("  --  get_episode_evidence (no episode in the last 24h to inspect)")
    if failures:
        print(f"\n{len(failures)} call(s) failed:")
        for failure in failures:
            print("  " + failure)
        return 1
    print("\nlive check passed")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(run()))
