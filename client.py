"""HTTP client for the Weirvern OS read API.

fathom talks to Weirvern OS over its operator HTTP API (`/api/v1/...`), so it needs
no code from the v2 repository and cannot disturb it. This module holds every
detail of talking to it: the base URL, the credential, the read helpers, and the
mapping from an HTTP failure to a sentence a model can act on.

Authentication is a Weirvern OS API token sent as `Authorization: Bearer wvt_…`.
Mint a viewer token for the read tools; `propose_block` needs an admin token
because it files a block proposal (still no enforcement: an operator approves in
the console). Tokens are revocable from the console's Settings view or
`POST /api/v1/tokens`.

Nothing here prints to stdout; stdout carries the MCP protocol.
"""

import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

# No default on purpose. The deployment address is environment specific and does
# not belong in a repository, so fathom refuses to guess and says so instead.
API_URL_ENV = "WEIRVERN_API_URL"

# Weirvern OS reads API tokens from `Authorization: Bearer <token>`. A view token
# (role viewer) is enough for every read tool; propose_block needs role admin.
TOKEN_ENV = "WEIRVERN_TOKEN"
TOKEN_FILE_ENV = "WEIRVERN_TOKEN_FILE"

# The client identifies itself so a proxy log shows who asked.
USER_AGENT = "fathom/0.2 (Weirvern OS agent client)"


def _log(message):
    """Write a diagnostic line to stderr, never to stdout."""
    print(message, file=sys.stderr)


class WeirvernError(Exception):
    """An API call that could not be completed, with a message for the model."""


def _ssl_context():
    """Trust the deployment's own CA when one is supplied, else verify normally.

    Weirvern OS serves its operator API over TLS with its own certificate on the
    appliance build. Pointing WEIRVERN_CA_BUNDLE at that certificate keeps
    verification on; disabling verification would make fathom blind to exactly
    the interception it exists to report on.
    """
    bundle = os.environ.get("WEIRVERN_CA_BUNDLE", "").strip()
    if bundle:
        try:
            return ssl.create_default_context(cafile=bundle)
        except OSError as exc:
            raise WeirvernError(
                f"Could not load the CA bundle at {bundle}: {exc.strerror or exc}. "
                "Point WEIRVERN_CA_BUNDLE at the console's CA certificate, or unset it "
                "to use the system trust store."
            ) from exc
    return ssl.create_default_context()


def base_url():
    """The Weirvern OS base URL, without a trailing slash.

    Raises:
        WeirvernError: if WEIRVERN_API_URL is unset, rather than guessing one.
    """
    url = os.environ.get(API_URL_ENV, "").strip()
    if not url:
        raise WeirvernError(
            f"{API_URL_ENV} is not set. Point it at the Weirvern OS console, for "
            "example http://wvdev.home:8080 or the address you use in a browser."
        )
    return url.rstrip("/")


def _read_secret_file(path: str, what: str) -> str:
    """Read a credential from a file, with an error that names the file.

    A file is preferred over the environment for a long-lived secret: an exported
    variable is readable from /proc/<pid>/environ by anything running as the same
    user, and it survives in shell history if it was set inline.
    """
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as handle:
            value = handle.read().strip()
    except OSError as exc:
        raise WeirvernError(
            f"Could not read the {what} file at {path}: {exc.strerror}."
        ) from exc
    if not value:
        raise WeirvernError(f"The {what} file at {path} is empty.")
    return value


def _credential() -> str:
    """The API token fathom should present.

    Order: WEIRVERN_TOKEN, then the file named by WEIRVERN_TOKEN_FILE.

    Raises:
        WeirvernError: if no token is configured.
    """
    token = os.environ.get(TOKEN_ENV, "").strip()
    if not token:
        path = os.environ.get(TOKEN_FILE_ENV, "").strip()
        if path:
            token = _read_secret_file(path, "token")
    if token:
        return token
    raise WeirvernError(
        "No Weirvern OS API token is configured. Set WEIRVERN_TOKEN_FILE to a file "
        "holding a token minted on the console (POST /api/v1/tokens, role viewer for "
        "reads, role admin for propose_block), or WEIRVERN_TOKEN to the token itself."
    )


def _send(method, path, body=None, params=None, token=None):
    """Perform one request and return parsed JSON.

    Args:
        method: HTTP method.
        path: absolute API path, for example '/api/v1/flows'.
        body: dict sent as JSON, or None.
        params: dict of query parameters, or None.
        token: API token to send; None means use the configured credential,
            "" means send no credential (the open health endpoint).

    Returns:
        The decoded JSON body, or {} for an empty response.

    Raises:
        WeirvernError: with a sentence describing what went wrong.
    """
    if token is None:
        token = _credential()
    url = base_url() + path
    if params:
        query = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        if query:
            url = f"{url}?{query}"

    data = None
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=25, context=_ssl_context()) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        detail = ""
        try:
            detail = str(json.loads(raw).get("error") or "")
        except (ValueError, AttributeError):
            detail = raw.decode("utf-8", "replace")[:200]
        if exc.code == 401:
            raise WeirvernError(
                "Weirvern OS refused the credential (401). The API token is wrong or "
                f"revoked, or it is not a v2 token (wvt_…). {detail}".strip()
            ) from exc
        if exc.code == 403:
            raise WeirvernError(
                "Weirvern OS refused this request for that token's role (403). "
                f"propose_block needs an admin token. {detail}".strip()
            ) from exc
        if exc.code == 404:
            raise WeirvernError(f"No such Weirvern OS resource (404). {detail}".strip()) from exc
        raise WeirvernError(
            f"Weirvern OS returned {exc.code}. {detail}".strip()
        ) from exc
    except urllib.error.URLError as exc:
        reason = exc.reason
        cert_problem = isinstance(reason, ssl.SSLCertVerificationError)
        cert_problem = cert_problem or "CERTIFICATE_VERIFY_FAILED" in str(reason)
        if cert_problem:
            raise WeirvernError(
                f"Weirvern OS's certificate is not trusted by this machine ({reason}). "
                "Point WEIRVERN_CA_BUNDLE at the console's CA certificate."
            ) from exc
        raise WeirvernError(
            f"Could not reach Weirvern OS at {base_url()}: {reason}. Check that the "
            "hub is running and that WEIRVERN_API_URL is right."
        ) from exc

    if not raw:
        return {}
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise WeirvernError("Weirvern OS returned something that is not JSON.") from exc


def get(path, params=None, token=None):
    """GET an API path as the configured token."""
    return _send("GET", path, params=params, token=token)


def post(path, body, token=None):
    """POST an API path as the configured token. The only write fathom performs."""
    return _send("POST", path, body=body, token=token or _credential())


# ---------------------------------------------------------------- read helpers
# One function per read surface fathom exposes. Everything above is plumbing;
# these are the only places that know a route name.


def health():
    """Liveness. Open, needs no credential."""
    return _send("GET", "/api/v1/health", token="")


def me(token=None):
    """The principal the configured token belongs to."""
    return get("/api/v1/auth/me", token=token)


def now(token=None):
    """The console's dashboard summary: sensors, episodes, policies, traffic, analyzer."""
    return get("/api/v1/now", token=token)


def sensors(token=None):
    """Enrolled sensors with state, drift, extensions and heartbeat status."""
    return get("/api/v1/sensors", token=token)


def episodes(hours=None, token=None, **filters):
    """Corroborated episodes, newest first (optionally limited to the last `hours`)."""
    params = dict(filters)
    if hours is not None:
        params["hours"] = hours
    return get("/api/v1/episodes", params=params, token=token)


def episode(episode_id, token=None):
    """One episode with its full evidence chain and reviews."""
    return get(f"/api/v1/episodes/{urllib.parse.quote(str(episode_id), safe='')}", token=token)


def detections(token=None, **filters):
    """Raw detector rows, newest first (host, detector, anomalous, hours, limit)."""
    return get("/api/v1/detections", params=filters, token=token)


def flows(token=None, **filters):
    """Canonical flow events (src, dst, host, port, proto, hours, limit)."""
    return get("/api/v1/flows", params=filters, token=token)


def zeek_log(log, token=None, **filters):
    """Canonical events for one Zeek log name: conn, dns, ssl, http, notice, signature."""
    return get(f"/api/v1/zeek/{urllib.parse.quote(str(log), safe='')}", params=dict(filters), token=token)


def dns(token=None, **filters):
    """DNS query events (host, query substring, hours, limit)."""
    return get("/api/v1/dns", params=filters, token=token)


def host(addr, token=None):
    """One host: role, assets + exposure, episodes, 24h traffic, peers, ports, DNS, signatures."""
    return get(f"/api/v1/hosts/{urllib.parse.quote(str(addr), safe='')}", token=token)


def top_talkers(token=None, **filters):
    """Traffic shape: top sources/destinations, protocol mix, ports, event kinds."""
    return get("/api/v1/top-talkers", params=filters, token=token)


def models(token=None):
    """Detector health and calibration snapshots (faults, FAR + CI + n, signature feeds)."""
    return get("/api/v1/models", token=token)


def audit(token=None, **filters):
    """The audit trail, newest first (limit)."""
    return get("/api/v1/audit", params=filters, token=token)


def audit_verify(token=None):
    """Audit hash-chain verification."""
    return get("/api/v1/audit/verify", token=token)


def proposals(token=None, **filters):
    """Block proposals, optionally filtered by status."""
    return get("/api/v1/proposals", params=filters, token=token)


def propose_block(host, reason, evidence="", ttl_minutes=0, token=None):
    """File a block proposal. This ENFORCES NOTHING on its own.

    The proposal is recorded with its reason and evidence, and an operator decides in the console
    (approval creates the block rule). That split is why an agent is allowed to call this at all:
    a detector that can block directly can take a network away on a bad day.
    """
    return post("/api/v1/proposals", {
        "host": host,
        "reason": reason,
        "evidence": evidence,
        "ttl_minutes": int(ttl_minutes or 0),
    }, token=token)
