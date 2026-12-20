# fathom

An [MCP](https://modelcontextprotocol.io) server that puts the **Weirvern OS** console in front of a
model as ten callable tools, so an investigation happens inside the agent loop instead of in a
terminal someone is copying output out of.

Ten tools. Nine read. One writes, and it files a block proposal rather than a block.

Fathom is the agent-facing read layer over the Weirvern OS operator API (`/api/v1/...`). It needs a
running Weirvern OS hub; it is not a standalone passive sensor. Everything it shows comes from the
hub: corroborated episodes with their evidence chain, raw detections, canonical flow/DNS/TLS/HTTP/
signature events, host summaries, detector health and calibration, the audit trail, and block
proposals.

## Why it exists

Weirvern OS collects flows, DNS, TLS, HTTP and signature events, groups independent detector families
into corroborated episodes, and explains every verdict. What it could not do is answer those
questions to an agent, one after another, while the agent follows a thread.

Fathom is that seam. Ask it what corroborated on one host, which detector row fired, what a host
talked to, what DNS names it resolved, whether the pipeline is healthy, and it reads the hub and
comes back with an answer. The agent never sees the hub's API; it sees tools with docstrings that
describe what the answer will be.

## The tools

| Tool | What it answers |
|---|---|
| `list_episodes` | What grouped into one incident on one host, its severity, corroborating families, exposure and signatures |
| `list_detections` | Raw detector rows: score vs threshold, anomalous flag, calibration (`calibrated` / `held` / `deterministic`) |
| `get_episode_evidence` | One episode's full evidence chain: families, calibration, exposure, playbook steps, signature evidence, reviews |
| `hunt_flows` | Canonical flow events for a host, source, destination or port |
| `get_host` | One host: declared role and assets (with CVE exposure), 24h traffic, peers, ports, DNS, signatures, recent episodes |
| `query_zeek` | One canonical event log: `conn` (flows), `dns`, `ssl`, `http`, `notice`, `signature` |
| `top_talkers` | Traffic shape: loudest sources/destinations, protocol mix, busiest ports, event-kind mix |
| `dns_names` | Names hosts resolved recently, for command and control triage |
| `alert_audit` | The pipeline's self-audit: sensors, detector health and faults, calibration strata, signature feed freshness, audit chain, recent audit entries |
| `propose_block` | **Propose** blocking a host. See the boundary below |

**One family is not corroboration.** A single-family episode is printed as "one family only, corroborated
by nothing else" instead of being listed as if it were corroborated. `severity` is the engine's own
band, not a judgement fathom makes; `score` is the primary family's score against its threshold, not a
probability.

**Held calibration is not an alert.** A detector stratum with fewer than 100 calibration windows is
`held`: it does not alert and it is shown with its n. `alert_audit` reports calibrated and held strata
separately.

**Signature evidence never scores.** Suricata EVE alerts appear as a separate evidence family on an
episode; they never enter `contributing`, severity or playbook matching.

**An empty answer says which empty it is.** No episodes in the window is reported as what the console
answered, with a pointer to `alert_audit` and `list_detections`; a payload whose shape changed is
reported as a contract change, not as an empty result.

### The write boundary

`propose_block` files a proposal (`POST /api/v1/proposals`). It needs an **admin** token; a viewer
token is refused with 403. Nothing is blocked by the call: an operator reviews the proposal in the
console, and approving it creates the block rule (`policy.create` is audited). That split is why an
agent is allowed to call it at all — a detector that can block directly can take a network away on a
bad day.

## Install

```bash
git clone https://github.com/HartlessHero/fathom.git
cd fathom
python -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Python 3.10 or newer. See [docs/SETUP.md](docs/SETUP.md) for the walkthrough: credential, client
registration and the optional `threat-hunt` skill.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `WEIRVERN_API_URL` | yes | The Weirvern OS console base URL, e.g. `https://console.example.com` or `http://wvdev.home:8080` |
| `WEIRVERN_TOKEN` | one of these | A Weirvern OS API token (`wvt_…`), sent as `Authorization: Bearer` |
| `WEIRVERN_TOKEN_FILE` | one of these | A file holding that token (preferred for a long-lived secret) |
| `WEIRVERN_CA_BUNDLE` | no | CA certificate to trust when the console uses its own CA |

A **viewer** token covers the nine read tools. `propose_block` needs an **admin** token.

**Create a token on the Weirvern OS console:** sign in as an admin, open **Settings → API tokens**
(or `POST /api/v1/tokens` with `{name, role}`), copy the `wvt_…` value once, and store it in a file
referenced by `WEIRVERN_TOKEN_FILE`.

Register the server with your MCP client; [.mcp.json.example](.mcp.json.example) is a starting point.

## Usage

Ask the agent in plain language. A typical hunt:

1. `list_episodes(hours=24)` — what corroborated, where, with which families
2. `get_episode_evidence(episode_id)` — the full chain, including exposure and playbook steps
3. `get_host(addr)` — what is normal for that host
4. `query_zeek("dns", host=addr)` and `hunt_flows(host=addr)` — follow the traffic
5. `propose_block(host, reason, evidence, ttl_minutes)` — only if the evidence justifies it; an operator decides

[docs/transcript.md](docs/transcript.md) shows one hunt call by call against the stub console.

## Failure modes and limitations

- **401** means the token is wrong, revoked, or not a Weirvern OS token (`wvt_…`); **403** on
  `propose_block` means the token's role is not admin. Each tool returns that as a sentence.
- **A read that failed is never reported as an empty result.** `fathom could not complete that read.`
  with the hub's error is returned instead.
- Weirvern OS ingests Zeek (canonical events) and optional Suricata EVE; there is no NetFlow feed, so
  `top_talkers` and `hunt_flows` are flow-event based, and `query_zeek` returns canonical events with
  `attrs`, not raw Zeek TSV.
- `list_episodes` and `list_detections` cap what they fetch (the API caps detection/detection rows at
  500); large windows are truncated rather than paged.
- `hunt_flows` refuses to run without a filter, on purpose.

## License

MIT — see [LICENSE](LICENSE).

## Repository layout

| Path | Contents |
|---|---|
| `server.py` | The ten MCP tools and their text shapers |
| `client.py` | HTTP client for the Weirvern OS API (`/api/v1/...`, Bearer token) |
| `docs/SETUP.md` | Install and credential walkthrough |
| `docs/transcript.md` | One hunt, every tool, against the stub (STUB, not live) |
| `scripts/stub_console.py` | Deterministic stand-in for the hub API, used by tests and demos |
| `scripts/live_check.py` | Run every tool against a real hub |
| `scripts/smoke_tools.py` · `scripts/check_tools.py` · `scripts/list_tools.py` | Tool registry and stdio checks |
| `tests/` | pytest suite (no live console contacted) |
| `.claude/skills/threat-hunt/` | Operator skill: how to investigate an episode |
| `.mcp.json` | OPTIONAL, gitignored: your machine's MCP registration |

`.mcp.json` holds absolute paths for this machine and is gitignored; copy it from `.mcp.json.example`.
