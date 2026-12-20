# Setup

Fathom is a stdio MCP server. This guide covers the three things an install
needs: a credential, a client registration, and (optionally) the `threat-hunt`
skill. The README has the tool reference and the full environment table; this file
is the walkthrough.

- [What you need](#what-you-need)
- [1. Install](#1-install)
- [2. Configure a credential](#2-configure-a-credential)
- [3. Register the server](#3-register-the-server)
- [Install the threat-hunt skill](#install-the-threat-hunt-skill)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)

## What you need

| | |
|---|---|
| Python | 3.10 or newer |
| A console | A running Weirvern OS hub, reachable from this machine |
| A credential | A **viewer** API token for the nine read tools. An **admin** token only if `propose_block` must file proposals |
| The console CA | Only if the console uses a private CA. Point `WEIRVERN_CA_BUNDLE` at it; do not disable verification |

## 1. Install

```bash
git clone https://github.com/HartlessHero/fathom.git
cd fathom
python -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

## 2. Configure a credential

Create a token on the Weirvern OS console: sign in as an admin, open **Settings → API tokens**, choose
a role (`viewer` for reads; `admin` only if `propose_block` is needed) and copy the `wvt_…` value once.
(API: `POST /api/v1/tokens` with `{"name": "fathom", "role": "viewer"}`.)

Store it in a file only your user can read:

```bash
umask 077
printf '%s' 'wvt_…' > ~/.config/fathom/agent-token
```

Point fathom at the hub and the token file:

```bash
export WEIRVERN_API_URL=http://your-console.example.com:8080
export WEIRVERN_TOKEN_FILE=$HOME/.config/fathom/agent-token
```

Check it with the live script (it exercises every tool once; the proposal it files targets the
documentation address `192.0.2.10` and is safe to reject):

```bash
.venv/bin/python scripts/live_check.py
```

## 3. Register the server

Copy `.mcp.json.example` to `.mcp.json` (gitignored) and set the absolute paths and environment for
this machine:

```json
{
  "mcpServers": {
    "fathom": {
      "command": "/absolute/path/to/fathom/.venv/bin/python",
      "args": ["/absolute/path/to/fathom/server.py"],
      "env": {
        "WEIRVERN_API_URL": "https://console.example.com",
        "WEIRVERN_TOKEN_FILE": "/absolute/path/to/agent-token"
      }
    }
  }
}
```

The server writes diagnostics to stderr only; stdout carries the MCP protocol.

## Install the threat-hunt skill

Copy `.claude/skills/threat-hunt/SKILL.md` into your agent's skills directory (for Claude Code:
`.claude/skills/threat-hunt/SKILL.md`). It encodes the investigation procedure in Weirvern OS
vocabulary: episodes, corroborated families, exposure, held calibration, signature evidence, and the
propose-never-block boundary.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `fathom could not complete that read. Weirvern OS refused the credential (401)` | Token wrong, revoked, or not a v2 token (`wvt_…`) |
| `…refused this request for that token's role (403)` on `propose_block` | The token is `viewer`; `propose_block` needs `admin` |
| `Could not reach Weirvern OS at …` | `WEIRVERN_API_URL` wrong or the hub is down |
| `…certificate is not trusted by this machine` | Point `WEIRVERN_CA_BUNDLE` at the hub's CA |
| `No Weirvern OS API token is configured` | Set `WEIRVERN_TOKEN_FILE` or `WEIRVERN_TOKEN` |

## Security notes

- Prefer `WEIRVERN_TOKEN_FILE` over exporting the token in a shell.
- A viewer token cannot change anything; `propose_block` only files a proposal, and an operator must
  approve it in the console before any block rule exists.
- Fathom never disables TLS verification.
- The audit trail records `proposal.create` under the token's name (`token:<name>`).
