"""Pluggable External / Cloud Edge and Overlay providers for Lanarchy 1.0.

Eliminates hardcoded cloud endpoint lists in ``inventory.json`` (so retired
workers/apps disappear automatically) via a clean read-only ``ExternalProvider``
contract and concrete adapters:
  - ``ExternalEndpoint``: canonical frozen dataclass for cloud/edge endpoints.
  - ``ExternalProvider(BaseProvider)``: strictly read-only ABC (``provider_kind = 'external'``)
    so future providers (Fly.io, Cloudflare Tunnel, Tailscale Funnel, Railway,
    Vercel) slot in cleanly.
  - ``CloudflareExternalProvider``: discovers Workers & Tunnels via the modern
    Cloudflare ``cf`` CLI (NEVER deprecated ``wrangler``!) with optional
    read-only Cloudflare v4 API token fallback (mode-0600 secrets).
  - ``ModalExternalProvider``: discovers deployed Modal apps via
    ``modal app list --json`` (gracefully disabled when CLI is absent; reads
    ``~/.modal.toml`` profile metadata without ever exposing tokens).
  - ``TailscaleOverlayProvider`` (alias ``TailscaleProvider``): read-only
    ``tailscale status --json`` ``NetworkProvider`` emitting overlay-scoped
    peers and MagicDNS records (``scope='overlay'``) without EVER polluting
    physical LAN online/offline counts.

Pure Python 3 standard library + ``plugin_paths`` only. Strictly read-only.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import quote, urlparse

from collectors.caddy import (
    MAX_RESPONSE_BYTES,
    build_verified_opener,
    read_limited_bytes,
)
from collectors.identity import normalize_fqdn, normalize_ip, sanitize_plain_text
from collectors.providers import (
    BaseProvider,
    ClientObservation,
    DnsRecordObservation,
    ExternalEndpointObservation,
    ExternalProvider,
    NetworkProvider,
    ObservationBatch,
    ProxyUpstream,
    sanitize_provider_error,
    utc_now_iso,
)
from collectors.traefik import load_private_secrets
from plugin_paths import state_dir

VALID_EXTERNAL_KINDS: frozenset[str] = frozenset({"worker", "app", "tunnel", "funnel", "overlay"})

DEFAULT_CLI_TIMEOUT_S = 8.0
TAILSCALE_TIMEOUT_S = 4.0
CF_API_BASE = "https://api.cloudflare.com/client/v4"

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SECRET_FIELD_RE = re.compile(r"(token|secret|password|apikey|api_key|credential|auth)", re.I)
_SECRET_KEY_NAMES: frozenset[str] = frozenset(
    {
        "token",
        "tokenid",
        "tokensecret",
        "apitoken",
        "apikey",
        "secret",
        "secretkey",
        "password",
        "passwd",
        "passphrase",
        "credential",
        "credentials",
        "authorization",
        "auth",
        "cookie",
        "cookies",
        "session",
        "jwt",
        "bearer",
        "xapikey",
    }
)
_SECRET_KEY_SUFFIXES: tuple[str, ...] = (
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "credential",
    "credentials",
)
_TOML_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_TOML_KV_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=\s*(.+?)\s*$")
_CF_TABLE_SEP_RE = re.compile(r"^[\s│|+\-─═]+$")
_CF_AUTH_ERR_RE = re.compile(
    r"(not logged in|authentication|unauthorized|invalid token|missing account|401|403|cf auth login)",
    re.I,
)

CommandRunner = Callable[[list[str], float], tuple[int, str, str]]


def _default_run_cli(args: list[str], timeout: float = DEFAULT_CLI_TIMEOUT_S) -> tuple[int, str, str]:
    """Run a read-only CLI command with ``shell=False`` and strict timeout."""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except (FileNotFoundError, OSError) as exc:
        return 127, "", type(exc).__name__


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text or "")


def _extract_json_from_cli(stdout: str) -> Any | None:
    """Extract JSON payload from CLI output, tolerating leading banner lines or ANSI codes."""
    cleaned = _strip_ansi(stdout).strip()
    if not cleaned:
        return None
    # Fast path: entire stdout is valid JSON
    try:
        return json.loads(cleaned)
    except ValueError:
        pass
    # Scan for the first JSON array or object after CLI banner lines
    decoder = json.JSONDecoder()
    for idx, ch in enumerate(cleaned):
        if ch in "[{":
            try:
                obj, _end = decoder.raw_decode(cleaned, idx)
                return obj
            except ValueError:
                continue
    return None


def _is_secret_key(key: object) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
    if normalized in _SECRET_KEY_NAMES:
        return True
    return any(normalized.endswith(suffix) for suffix in _SECRET_KEY_SUFFIXES)


def _redact_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for k, v in value.items():
            if _is_secret_key(k):
                continue
            clean[str(k)] = _redact_value(v)
        return clean
    if isinstance(value, (list, tuple)):
        return [_redact_value(item) for item in value]
    return value


def _redact_metadata(meta: Mapping[str, Any] | None) -> dict[str, Any]:
    """Recursively strip secret-like keys from nested metadata mappings/sequences."""
    redacted = _redact_value(meta or {})
    return redacted if isinstance(redacted, dict) else {}


def _hostname_from_url(url: str | None) -> str | None:
    if not url:
        return None
    try:
        host = urlparse(url).hostname
    except ValueError:
        return None
    if not host:
        return None
    return normalize_fqdn(host) or None


# ---------------------------------------------------------------------------
# ExternalProvider helpers (contract comes from collectors.providers)
# ---------------------------------------------------------------------------


def collect_external_endpoints(
    providers: Iterable[ExternalProvider],
) -> tuple[list[ExternalEndpointObservation], list[ObservationBatch]]:
    """Run all ExternalProviders independently with fault isolation."""
    all_endpoints: list[ExternalEndpointObservation] = []
    batches: list[ObservationBatch] = []

    for provider in providers:
        started = utc_now_iso()
        try:
            batch = provider.collect()
            if not isinstance(batch, ObservationBatch):
                raise TypeError(f"provider returned {type(batch).__name__} instead of ObservationBatch")
            batches.append(batch)
            all_endpoints.extend(
                obs for obs in batch.observations if isinstance(obs, ExternalEndpointObservation)
            )
        except Exception as exc:
            batches.append(
                ObservationBatch(
                    source_id=provider.source_id,
                    provider_kind=provider.provider_kind,
                    started_at=started,
                    finished_at=utc_now_iso(),
                    status="unreachable",
                    capabilities=provider.capabilities,
                    error=sanitize_provider_error(exc),
                    observations=(),
                )
            )

    return all_endpoints, batches


# ---------------------------------------------------------------------------
# Cloudflare ExternalProvider (modern `cf` CLI + optional v4 API token fallback)
# NEVER uses deprecated `wrangler`!
# ---------------------------------------------------------------------------


def _natural_version_key(name: str) -> tuple[tuple[int, Any], ...]:
    parts = re.findall(r"\d+|\D+", str(name))
    key: list[tuple[int, Any]] = []
    for part in parts:
        if part.isdigit():
            key.append((0, int(part)))
        else:
            key.append((1, part.lower()))
    return tuple(key)


def find_cf_binary(
    explicit: str | Path | None = None,
    *,
    home_dir: Path | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> str | None:
    """Locate the Cloudflare ``cf`` CLI safely on PATH and mise install locations."""
    if explicit:
        p = Path(explicit)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
        return None

    found = which_fn("cf")
    if found and os.access(found, os.X_OK):
        return found

    home = Path(home_dir) if home_dir else Path.home()
    candidates: list[Path] = [
        home / ".local" / "share" / "mise" / "shims" / "cf",
    ]
    mise_installs = home / ".local" / "share" / "mise" / "installs" / "npm-cf"
    if mise_installs.is_dir():
        version_dirs = sorted(mise_installs.iterdir(), key=lambda p: _natural_version_key(p.name), reverse=True)
        for vdir in version_dirs:
            candidates.append(vdir / "node_modules" / ".bin" / "cf")
            candidates.append(vdir / "bin" / "cf")

    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _parse_cli_table(text: str) -> list[dict[str, str]]:
    """Parse ASCII/Unicode box or whitespace-aligned CLI table into row dicts."""
    lines = [ln.rstrip() for ln in _strip_ansi(text).splitlines() if ln.strip()]
    # Skip leading cf banner lines
    filtered: list[str] = []
    for ln in lines:
        s = ln.strip()
        if s.startswith(("🍊", "cf ", "─", "═", "┌", "└", "├", "╰", "╭")):
            continue
        if _CF_TABLE_SEP_RE.match(s):
            continue
        filtered.append(ln)
    if len(filtered) < 2:
        return []

    def _split_row(line: str) -> list[str]:
        if "│" in line or "|" in line:
            sep = "│" if "│" in line else "|"
            return [c.strip() for c in line.strip().strip(sep).split(sep)]
        return [c.strip() for c in re.split(r"\s{2,}", line.strip()) if c.strip()]

    headers = [h.lower().replace(" ", "_") for h in _split_row(filtered[0])]
    if not headers or len(headers) < 2:
        return []
    rows: list[dict[str, str]] = []
    for ln in filtered[1:]:
        cells = _split_row(ln)
        if not cells:
            continue
        row: dict[str, str] = {}
        for idx, hdr in enumerate(headers):
            row[hdr] = cells[idx] if idx < len(cells) else ""
        if any(row.values()):
            rows.append(row)
    return rows


def _extract_cf_list(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        for key in ("result", "workers", "scripts", "tunnels", "projects", "data", "items"):
            val = payload.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []


def _normalize_route_url(cand: str) -> str:
    clean = cand.strip()
    if clean.endswith("/*"):
        clean = clean[:-2]
    return clean if "://" in clean else f"https://{clean.rstrip('/*')}"


def _worker_url_from_item(item: dict[str, Any], name: str, workers_subdomain: str | None) -> str | None:
    for key in ("url", "endpoint", "primary_url"):
        val = sanitize_plain_text(item.get(key))
        if val.startswith(("http://", "https://")):
            return val
    routes = item.get("routes") or item.get("domains") or item.get("custom_domains")
    if isinstance(routes, list):
        for r in routes:
            if isinstance(r, str) and r.strip():
                return _normalize_route_url(r)
            if isinstance(r, dict):
                pat = sanitize_plain_text(r.get("hostname") or r.get("pattern") or r.get("domain"))
                if pat:
                    return _normalize_route_url(pat)
    sub = item.get("subdomain")
    if isinstance(sub, dict):
        sub_enabled = sub.get("enabled", True)
        sub_name = sanitize_plain_text(sub.get("name")) or workers_subdomain
        if sub_enabled and sub_name and name:
            return f"https://{name}.{sub_name}.workers.dev"
    elif isinstance(sub, str) and sub.strip() and name:
        return f"https://{name}.{sub.strip()}.workers.dev"
    elif workers_subdomain and name:
        return f"https://{name}.{workers_subdomain}.workers.dev"
    return None


def parse_cf_workers_output(
    output: str | Any,
    *,
    source_id: str = "external:cloudflare",
    workers_subdomain: str | None = None,
    account: str | None = None,
    observed_at: str | None = None,
) -> list[ExternalEndpointObservation]:
    """Parse ``cf workers list`` (JSON or table) or Cloudflare v4 ``/workers/scripts`` JSON."""
    ts = observed_at or utc_now_iso()
    if isinstance(output, str):
        parsed = _extract_json_from_cli(output)
        items = _extract_cf_list(parsed) if parsed is not None else _parse_cli_table(output)
    else:
        items = _extract_cf_list(output)

    endpoints: list[ExternalEndpointObservation] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        name = sanitize_plain_text(item.get("name") or item.get("id") or item.get("script_name"))
        if not name:
            continue
        raw_id = sanitize_plain_text(item.get("id") or item.get("tag") or name)
        eid = f"cf:worker:{raw_id}"
        if eid in seen:
            continue
        seen.add(eid)
        updated = sanitize_plain_text(
            item.get("updated_on")
            or item.get("modified_on")
            or item.get("deployed_on")
            or item.get("updated")
            or item.get("created_on")
        ) or None
        status = sanitize_plain_text(item.get("status")).lower() or "active"
        url = _worker_url_from_item(item, name, workers_subdomain)
        endpoints.append(
            ExternalEndpointObservation(
                endpoint_id=eid,
                source_id=source_id,
                platform="cloudflare",
                observed_at=updated or ts,
                account=sanitize_plain_text(account) or None,
                kind="worker",
                hostname=_hostname_from_url(url),
                url=url,
                status=status,
                provenance="observed",
            )
        )
    return endpoints


def parse_cf_tunnels_output(
    output: str | Any,
    *,
    source_id: str = "external:cloudflare",
    account: str | None = None,
    observed_at: str | None = None,
) -> list[ExternalEndpointObservation]:
    """Parse ``cf tunnels list --is-deleted=false`` (JSON or table) or v4 ``/cfd_tunnel`` JSON."""
    ts = observed_at or utc_now_iso()
    if isinstance(output, str):
        parsed = _extract_json_from_cli(output)
        items = _extract_cf_list(parsed) if parsed is not None else _parse_cli_table(output)
    else:
        items = _extract_cf_list(output)

    endpoints: list[ExternalEndpointObservation] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("deleted_at") or item.get("is_deleted") is True:
            continue
        name = sanitize_plain_text(item.get("name") or item.get("id") or item.get("uuid"))
        if not name:
            continue
        raw_id = sanitize_plain_text(item.get("id") or item.get("uuid") or name)
        eid = f"cf:tunnel:{raw_id}"
        if eid in seen:
            continue
        seen.add(eid)

        status = sanitize_plain_text(item.get("status")).lower() or "unknown"
        updated = sanitize_plain_text(
            item.get("conns_active_at")
            or item.get("updated_at")
            or item.get("created_at")
        ) or None
        url = f"https://{raw_id}.cfargotunnel.com" if raw_id != name else None
        endpoints.append(
            ExternalEndpointObservation(
                endpoint_id=eid,
                source_id=source_id,
                platform="cloudflare",
                observed_at=updated or ts,
                account=sanitize_plain_text(account) or None,
                kind="tunnel",
                hostname=_hostname_from_url(url),
                url=url,
                status=status,
                provenance="observed",
            )
        )
    return endpoints


def parse_cf_pages_output(
    output: str | Any,
    *,
    source_id: str = "external:cloudflare",
    account: str | None = None,
    observed_at: str | None = None,
) -> list[ExternalEndpointObservation]:
    """Parse ``cf pages list`` (JSON or table) into ``ExternalEndpointObservation(kind='app')`` items."""
    ts = observed_at or utc_now_iso()
    if isinstance(output, str):
        parsed = _extract_json_from_cli(output)
        items = _extract_cf_list(parsed) if parsed is not None else _parse_cli_table(output)
    else:
        items = _extract_cf_list(output)

    endpoints: list[ExternalEndpointObservation] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        name = sanitize_plain_text(item.get("name") or item.get("id"))
        if not name:
            continue
        raw_id = sanitize_plain_text(item.get("id") or name)
        eid = f"cf:pages:{raw_id}"
        if eid in seen:
            continue
        seen.add(eid)
        subdomain = sanitize_plain_text(item.get("subdomain"))
        domains = item.get("domains") if isinstance(item.get("domains"), list) else []
        url: str | None = None
        if domains:
            first_dom = sanitize_plain_text(domains[0])
            if first_dom:
                url = first_dom if "://" in first_dom else f"https://{first_dom}"
        elif subdomain:
            url = subdomain if "://" in subdomain else f"https://{subdomain}"
        latest = item.get("latest_deployment")
        updated = sanitize_plain_text(
            latest.get("modified_on") if isinstance(latest, dict) else item.get("created_on")
        ) or None
        endpoints.append(
            ExternalEndpointObservation(
                endpoint_id=eid,
                source_id=source_id,
                platform="cloudflare",
                observed_at=updated or ts,
                account=sanitize_plain_text(account) or None,
                kind="app",
                hostname=_hostname_from_url(url),
                url=url,
                status="active",
                provenance="observed",
            )
        )
    return endpoints


def default_cloudflare_secrets_path() -> Path:
    return state_dir() / "cloudflare-secrets.json"


class CloudflareExternalProvider(ExternalProvider):
    """Read-only Cloudflare Workers & Tunnels discovery via ``cf`` CLI (NEVER ``wrangler``)
    with optional read-only Cloudflare v4 API token fallback.
    """

    def __init__(
        self,
        *,
        source_id: str = "external:cloudflare",
        cf_binary: str | Path | None = None,
        profile: str | None = None,
        include_tunnels: bool = True,
        include_pages: bool = False,
        secrets_path: Path | str | None = None,
        account_id: str | None = None,
        workers_subdomain: str | None = None,
        timeout_s: float = DEFAULT_CLI_TIMEOUT_S,
        runner: CommandRunner = _default_run_cli,
        api_getter: Callable[[str, dict[str, str], float], Any] | None = None,
        which_fn: Callable[[str], str | None] = shutil.which,
        home_dir: Path | None = None,
    ) -> None:
        self._source_id = source_id
        self._explicit_cf = cf_binary
        self._profile = sanitize_plain_text(profile) or None
        self._include_tunnels = bool(include_tunnels)
        self._include_pages = bool(include_pages)
        self._secrets_path = Path(secrets_path) if secrets_path else None
        self._account_id = sanitize_plain_text(account_id) or None
        self._workers_subdomain = sanitize_plain_text(workers_subdomain) or None
        self._timeout_s = float(timeout_s)
        self._runner = runner
        self._api_getter = api_getter
        self._which_fn = which_fn
        self._home_dir = home_dir

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def capabilities(self) -> tuple[str, ...]:
        caps = ["cf_cli", "workers_discovery", "read_only"]
        if self._include_tunnels:
            caps.append("tunnels_discovery")
        if self._include_pages:
            caps.append("pages_discovery")
        caps.append("cf_v4_api_fallback")
        return tuple(caps)

    def _resolve_cf_bin(self) -> str | None:
        return find_cf_binary(
            self._explicit_cf,
            home_dir=self._home_dir,
            which_fn=self._which_fn,
        )

    def _load_api_credentials(self) -> tuple[str, str]:
        path = self._secrets_path or default_cloudflare_secrets_path()
        secrets = load_private_secrets(path)
        token = (
            secrets.get("apiToken")
            or secrets.get("api_token")
            or secrets.get("token")
            or secrets.get("CLOUDFLARE_API_TOKEN")
            or os.environ.get("CLOUDFLARE_API_TOKEN")
            or ""
        ).strip()
        acct = (
            self._account_id
            or secrets.get("accountId")
            or secrets.get("account_id")
            or secrets.get("CLOUDFLARE_ACCOUNT_ID")
            or os.environ.get("CLOUDFLARE_ACCOUNT_ID")
            or ""
        ).strip()
        return token, acct

    def _cf_cmd(self, *subargs: str) -> list[str]:
        cf_bin = self._resolve_cf_bin()
        if not cf_bin:
            raise FileNotFoundError("cf CLI not found")
        cmd = [cf_bin, "-q"]
        if self._profile:
            cmd.extend(["--profile", self._profile])
        cmd.extend(subargs)
        return cmd

    def _api_get_json(self, path: str, token: str) -> Any:
        url = f"{CF_API_BASE}{path}"
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        if self._api_getter is not None:
            return self._api_getter(url, headers, self._timeout_s)
        req = urllib.request.Request(url, headers=headers, method="GET")
        opener = build_verified_opener(url)
        with opener.open(req, timeout=self._timeout_s) as resp:
            raw = read_limited_bytes(resp, max_bytes=MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
        return json.loads(raw) if raw else {}

    def _collect_via_api(self, token: str, account_id: str) -> tuple[list[ExternalEndpointObservation], list[str]]:
        endpoints: list[ExternalEndpointObservation] = []
        warnings: list[str] = []
        subdomain = self._workers_subdomain
        acct = quote(str(account_id), safe="")

        if not subdomain:
            try:
                sub_payload = self._api_get_json(f"/accounts/{acct}/workers/subdomain", token)
                if isinstance(sub_payload, dict) and isinstance(sub_payload.get("result"), dict):
                    subdomain = sanitize_plain_text(sub_payload["result"].get("subdomain")) or None
            except Exception:
                pass

        workers_payload = self._api_get_json(f"/accounts/{acct}/workers/scripts", token)
        endpoints.extend(
            parse_cf_workers_output(
                workers_payload,
                source_id=self.source_id,
                workers_subdomain=subdomain,
                account=account_id,
            )
        )

        if self._include_tunnels:
            try:
                tunnels_payload = self._api_get_json(
                    f"/accounts/{acct}/cfd_tunnel?is_deleted=false",
                    token,
                )
                endpoints.extend(
                    parse_cf_tunnels_output(
                        tunnels_payload,
                        source_id=self.source_id,
                        account=account_id,
                    )
                )
            except Exception:
                warnings.append("cf_tunnels_api_failed")

        return endpoints, warnings

    def probe(self) -> dict[str, Any]:
        cf_bin = self._resolve_cf_bin()
        token, acct = self._load_api_credentials()
        has_api = bool(token and acct)
        available = bool(cf_bin or has_api)
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "available": available,
            "cfBinary": cf_bin,
            "hasApiFallback": has_api,
            "capabilities": list(self.capabilities),
            "error": None if available else "cf_not_configured",
        }

    def collect(self) -> ObservationBatch:
        started = utc_now_iso()
        cf_bin = self._resolve_cf_bin()
        token, acct = self._load_api_credentials()

        if not cf_bin and not (token and acct):
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="disabled",
                capabilities=self.capabilities,
                error="cf_not_configured",
                observations=(),
            )

        endpoints: list[ExternalEndpointObservation] = []
        warnings: list[str] = []
        used_mode = "cf_cli"

        if cf_bin:
            rc_w, out_w, err_w = self._runner(self._cf_cmd("workers", "list"), self._timeout_s)
            if rc_w == 0:
                endpoints.extend(
                    parse_cf_workers_output(
                        out_w,
                        source_id=self.source_id,
                        workers_subdomain=self._workers_subdomain,
                    )
                )
                if self._include_tunnels:
                    rc_t, out_t, err_t = self._runner(
                        self._cf_cmd("tunnels", "list", "--is-deleted=false"),
                        self._timeout_s,
                    )
                    if rc_t == 0:
                        endpoints.extend(parse_cf_tunnels_output(out_t, source_id=self.source_id))
                    else:
                        warnings.append("cf_tunnels_list_failed")
                if self._include_pages:
                    rc_p, out_p, err_p = self._runner(self._cf_cmd("pages", "list"), self._timeout_s)
                    if rc_p == 0:
                        endpoints.extend(parse_cf_pages_output(out_p, source_id=self.source_id))
                    else:
                        warnings.append("cf_pages_list_failed")

                return ObservationBatch(
                    source_id=self.source_id,
                    provider_kind=self.provider_kind,
                    started_at=started,
                    finished_at=utc_now_iso(),
                    status="partial" if warnings else "ok",
                    capabilities=self.capabilities,
                    error="; ".join(warnings) if warnings else None,
                    observations=tuple(endpoints),
                    metadata=_redact_metadata({"mode": used_mode, "cfBinary": cf_bin, "warnings": warnings}),
                )

            # cf CLI failed — try API fallback if configured, otherwise report status honestly
            if not (token and acct):
                combined = f"{err_w} {out_w}".strip()
                status = "auth_failed" if _CF_AUTH_ERR_RE.search(combined) else "unreachable"
                return ObservationBatch(
                    source_id=self.source_id,
                    provider_kind=self.provider_kind,
                    started_at=started,
                    finished_at=utc_now_iso(),
                    status=status,
                    capabilities=self.capabilities,
                    error="cf_auth_failed" if status == "auth_failed" else "cf_workers_list_failed",
                    observations=(),
                    metadata=_redact_metadata({"mode": used_mode, "cfBinary": cf_bin}),
                )
            warnings.append("cf_cli_failed_using_api_fallback")

        # Read-only Cloudflare v4 API token fallback
        used_mode = "cf_api"
        try:
            api_endpoints, api_warnings = self._collect_via_api(token, acct)
            warnings.extend(api_warnings)
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="partial" if warnings else "ok",
                capabilities=self.capabilities,
                error="; ".join(warnings) if warnings else None,
                observations=tuple(api_endpoints),
                metadata=_redact_metadata({"mode": used_mode, "warnings": warnings}),
            )
        except urllib.error.HTTPError as exc:
            st = "auth_failed" if exc.code in (401, 403) else ("rate_limited" if exc.code == 429 else "unreachable")
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status=st,
                capabilities=self.capabilities,
                error=f"cf_api_http_{exc.code}",
                observations=(),
                metadata=_redact_metadata({"mode": used_mode}),
            )
        except Exception as exc:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="unreachable",
                capabilities=self.capabilities,
                error=sanitize_provider_error(exc),
                observations=(),
                metadata=_redact_metadata({"mode": used_mode}),
            )


# ---------------------------------------------------------------------------
# Modal ExternalProvider (`modal app list --json` + safe ~/.modal.toml profile read)
# ---------------------------------------------------------------------------


def find_modal_binary(
    explicit: str | Path | None = None,
    *,
    home_dir: Path | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> str | None:
    if explicit:
        p = Path(explicit)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
        return None
    found = which_fn("modal")
    if found and os.access(found, os.X_OK):
        return found
    home = Path(home_dir) if home_dir else Path.home()
    for cand in (
        home / ".local" / "bin" / "modal",
        home / ".local" / "share" / "mise" / "shims" / "modal",
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _read_private_toml_text(path: Path, *, max_bytes: int = MAX_RESPONSE_BYTES) -> str | None:
    """Read a private owner-only regular TOML file with O_NOFOLLOW and a size cap."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        import stat as _stat

        if not _stat.S_ISREG(st.st_mode):
            return None
        if st.st_uid != os.getuid():
            return None
        if st.st_mode & 0o077:
            return None
        if st.st_size > max_bytes:
            return None
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            fd = -1
            return fh.read(max_bytes + 1)
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def inspect_modal_toml_profile(toml_path: Path | str | None = None) -> dict[str, Any]:
    """Read non-secret profile metadata from ``~/.modal.toml``.

    Applies the same O_NOFOLLOW + owner + mode-0600 policy as other secrets files.
    Strictly NEVER reads, retains, logs, or returns ``token_id`` / ``token_secret``!
    """
    path = Path(toml_path) if toml_path else (Path.home() / ".modal.toml")
    if not path.is_file():
        return {"present": False, "activeProfile": None, "environment": None}
    text = _read_private_toml_text(path)
    if text is None:
        return {"present": False, "activeProfile": None, "environment": None}

    profiles: dict[str, dict[str, str]] = {}
    current_section: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        msec = _TOML_SECTION_RE.match(line)
        if msec:
            current_section = msec.group(1).strip().strip("\"'")
            profiles.setdefault(current_section, {})
            continue
        mkv = _TOML_KV_RE.match(line)
        if mkv and current_section is not None:
            k = mkv.group(1).strip()
            # Drop any credential/token keys immediately at parse time!
            if _is_secret_key(k):
                continue
            v = mkv.group(2).strip().strip("\"'")
            profiles[current_section][k] = v

    active: str | None = None
    for prof_name, vals in profiles.items():
        if vals.get("active", "").lower() == "true":
            active = prof_name
            break
    if active is None and profiles:
        active = next(iter(profiles.keys()))

    env_name = profiles.get(active, {}).get("environment") if active else None
    return {
        "present": True,
        "activeProfile": active,
        "environment": env_name or None,
        "profileCount": len(profiles),
    }


def parse_modal_apps_output(
    output: str | Any,
    *,
    source_id: str = "external:modal",
    include_stopped: bool = False,
    observed_at: str | None = None,
) -> tuple[list[ExternalEndpointObservation], int]:
    """Parse ``modal app list --json`` output into ``(endpoints, stopped_skipped)``."""
    ts = observed_at or utc_now_iso()
    if isinstance(output, str):
        parsed = _extract_json_from_cli(output)
    else:
        parsed = output

    if isinstance(parsed, list):
        items = [x for x in parsed if isinstance(x, dict)]
    elif isinstance(parsed, dict):
        items = []
        for key in ("apps", "data", "result", "items"):
            val = parsed.get(key)
            if isinstance(val, list):
                items = [x for x in val if isinstance(x, dict)]
                break
    else:
        items = []

    endpoints: list[ExternalEndpointObservation] = []
    stopped_skipped = 0
    seen: set[str] = set()

    for item in items:
        app_id = sanitize_plain_text(
            item.get("App ID") or item.get("app_id") or item.get("id")
        )
        name = sanitize_plain_text(
            item.get("Description") or item.get("Name") or item.get("name") or app_id
        )
        if not name:
            continue
        eid = f"modal:{app_id or name}"
        if eid in seen:
            continue

        raw_state = sanitize_plain_text(
            item.get("State") or item.get("state") or item.get("status")
        ).lower()
        stopped_at = sanitize_plain_text(item.get("Stopped at") or item.get("stopped_at"))
        is_stopped = raw_state in ("stopped", "disabled", "terminated") or bool(stopped_at)
        if is_stopped and not include_stopped:
            stopped_skipped += 1
            continue

        seen.add(eid)
        status = raw_state or ("stopped" if is_stopped else "deployed")
        url: str | None = None
        for ukey in ("URL", "url", "web_url", "endpoint"):
            cand = sanitize_plain_text(item.get(ukey))
            if cand.startswith(("http://", "https://")):
                url = cand
                break
        if not url and isinstance(item.get("endpoints"), list) and item["endpoints"]:
            first = item["endpoints"][0]
            if isinstance(first, str) and first.startswith(("http://", "https://")):
                url = first
            elif isinstance(first, dict):
                cand = sanitize_plain_text(first.get("url"))
                if cand.startswith(("http://", "https://")):
                    url = cand

        updated = sanitize_plain_text(
            item.get("Updated at")
            or item.get("updated_at")
            or item.get("Created at")
            or item.get("created_at")
        ) or None
        env = sanitize_plain_text(item.get("environment") or item.get("Environment")) or None

        endpoints.append(
            ExternalEndpointObservation(
                endpoint_id=eid,
                source_id=source_id,
                platform="modal",
                observed_at=updated or ts,
                environment=env,
                kind="app",
                hostname=_hostname_from_url(url),
                url=url,
                status=status,
                provenance="observed",
            )
        )

    return endpoints, stopped_skipped


class ModalExternalProvider(ExternalProvider):
    """Read-only Modal deployed app discovery via ``modal app list --json``."""

    def __init__(
        self,
        *,
        source_id: str = "external:modal",
        modal_binary: str | Path | None = None,
        environment: str | None = None,
        modal_toml_path: Path | str | None = None,
        include_stopped: bool = False,
        api_url: str | None = None,
        timeout_s: float = DEFAULT_CLI_TIMEOUT_S,
        runner: CommandRunner = _default_run_cli,
        api_getter: Callable[[str, dict[str, str], float], Any] | None = None,
        which_fn: Callable[[str], str | None] = shutil.which,
        home_dir: Path | None = None,
    ) -> None:
        self._source_id = source_id
        self._explicit_modal = modal_binary
        self._environment = sanitize_plain_text(environment) or None
        self._modal_toml_path = Path(modal_toml_path) if modal_toml_path else None
        self._include_stopped = bool(include_stopped)
        self._api_url = sanitize_plain_text(api_url) or None
        self._timeout_s = float(timeout_s)
        self._runner = runner
        self._api_getter = api_getter
        self._which_fn = which_fn
        self._home_dir = home_dir

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def capabilities(self) -> tuple[str, ...]:
        return ("modal_cli", "apps_discovery", "read_only")

    def _resolve_modal_bin(self) -> str | None:
        return find_modal_binary(
            self._explicit_modal,
            home_dir=self._home_dir,
            which_fn=self._which_fn,
        )

    def _profile_info(self) -> dict[str, Any]:
        default_toml = (Path(self._home_dir) / ".modal.toml") if self._home_dir else None
        return inspect_modal_toml_profile(self._modal_toml_path or default_toml)

    def probe(self) -> dict[str, Any]:
        modal_bin = self._resolve_modal_bin()
        profile_info = self._profile_info()
        available = bool(modal_bin or self._api_url)
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "available": available,
            "modalBinary": modal_bin,
            "hasModalConfig": bool(profile_info.get("present")),
            "activeProfile": profile_info.get("activeProfile"),
            "capabilities": list(self.capabilities),
            "error": None if available else "modal_cli_not_installed",
        }

    def collect(self) -> ObservationBatch:
        started = utc_now_iso()
        modal_bin = self._resolve_modal_bin()
        profile_info = self._profile_info()
        env_name = self._environment or profile_info.get("environment")

        if not modal_bin and not self._api_url:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="disabled",
                capabilities=self.capabilities,
                error="modal_cli_not_installed",
                observations=(),
                metadata=_redact_metadata(
                    {
                        "hasModalConfig": bool(profile_info.get("present")),
                        "activeProfile": profile_info.get("activeProfile"),
                    }
                ),
            )

        if modal_bin:
            cmd = [modal_bin, "app", "list", "--json"]
            if env_name:
                cmd.extend(["-e", str(env_name)])
            rc, stdout, stderr = self._runner(cmd, self._timeout_s)
            if rc != 0:
                combined = f"{stderr} {stdout}".strip()
                st = "auth_failed" if _CF_AUTH_ERR_RE.search(combined) or "token" in combined.lower() else "unreachable"
                return ObservationBatch(
                    source_id=self.source_id,
                    provider_kind=self.provider_kind,
                    started_at=started,
                    finished_at=utc_now_iso(),
                    status=st,
                    capabilities=self.capabilities,
                    error="modal_auth_failed" if st == "auth_failed" else "modal_app_list_failed",
                    observations=(),
                    metadata=_redact_metadata(
                        {
                            "mode": "modal_cli",
                            "hasModalConfig": bool(profile_info.get("present")),
                            "activeProfile": profile_info.get("activeProfile"),
                        }
                    ),
                )
            endpoints, skipped = parse_modal_apps_output(
                stdout,
                source_id=self.source_id,
                include_stopped=self._include_stopped,
            )
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="ok",
                capabilities=self.capabilities,
                observations=tuple(endpoints),
                metadata=_redact_metadata(
                    {
                        "mode": "modal_cli",
                        "stoppedSkipped": skipped,
                        "hasModalConfig": bool(profile_info.get("present")),
                        "activeProfile": profile_info.get("activeProfile"),
                        "environment": env_name,
                    }
                ),
            )

        # Optional read-only API endpoint adapter (strictly HTTPS when non-loopback)
        assert self._api_url is not None
        try:
            headers = {"Accept": "application/json"}
            if self._api_getter is not None:
                payload = self._api_getter(self._api_url, headers, self._timeout_s)
            else:
                parsed_url = urlparse(self._api_url)
                if parsed_url.scheme != "https":
                    raise PermissionError("Modal API adapter requires HTTPS")
                req = urllib.request.Request(self._api_url, headers=headers, method="GET")
                opener = build_verified_opener(self._api_url)
                with opener.open(req, timeout=self._timeout_s) as resp:
                    payload = json.loads(read_limited_bytes(resp).decode("utf-8", errors="replace"))
            endpoints, skipped = parse_modal_apps_output(
                payload,
                source_id=self.source_id,
                include_stopped=self._include_stopped,
            )
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="ok",
                capabilities=self.capabilities,
                observations=tuple(endpoints),
                metadata=_redact_metadata(
                    {
                        "mode": "modal_api",
                        "stoppedSkipped": skipped,
                        "hasModalConfig": bool(profile_info.get("present")),
                        "activeProfile": profile_info.get("activeProfile"),
                    }
                ),
            )
        except PermissionError:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="unreachable",
                capabilities=self.capabilities,
                error="modal_api_requires_https",
                observations=(),
            )
        except Exception as exc:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="unreachable",
                capabilities=self.capabilities,
                error=sanitize_provider_error(exc),
                observations=(),
            )


# ---------------------------------------------------------------------------
# Tailscale Overlay Provider (NetworkProvider — strictly scope="overlay")
# ---------------------------------------------------------------------------


def _extract_tailscale_nodes(payload: dict[str, Any]) -> list[tuple[str, dict[str, Any], bool]]:
    nodes: list[tuple[str, dict[str, Any], bool]] = []
    self_node = payload.get("Self")
    if isinstance(self_node, dict):
        key = sanitize_plain_text(self_node.get("PublicKey") or self_node.get("ID") or "self")
        nodes.append((key, self_node, True))
    peers = payload.get("Peer")
    if isinstance(peers, dict):
        for pkey, pnode in sorted(peers.items()):
            if isinstance(pnode, dict):
                nodes.append((str(pkey), pnode, False))
    return nodes


def parse_tailscale_status(
    payload: dict[str, Any],
    *,
    source_id: str = "overlay:tailscale",
    observed_at: str | None = None,
) -> tuple[list[ClientObservation], list[DnsRecordObservation], list[dict[str, Any]], list[ExternalEndpointObservation]]:
    """Parse ``tailscale status --json`` into strictly overlay-scoped observations.

    CRITICAL INVARIANT:
      - ``ClientObservation.scope`` is ALWAYS ``"overlay"``.
      - ``ClientObservation.connected`` is ALWAYS ``None`` (NEVER ``True`` or ``False``),
        so Tailscale control-plane ``Online`` NEVER inflates physical LAN ``hostsOnline``
        and Tailscale ``Online: false`` NEVER marks a physical LAN host ``offline``!
      - True overlay reachability (``online``, ``active``, ``lastHandshake``, ``exitNode``)
        is preserved honestly in ``overlay_peers`` and ``overlay_endpoints``.
    """
    ts = observed_at or utc_now_iso()
    clients: list[ClientObservation] = []
    dns_records: list[DnsRecordObservation] = []
    overlay_peers: list[dict[str, Any]] = []
    overlay_endpoints: list[ExternalEndpointObservation] = []

    if not isinstance(payload, dict):
        return clients, dns_records, overlay_peers, overlay_endpoints

    for node_key, node, is_self in _extract_tailscale_nodes(payload):
        host_name = sanitize_plain_text(node.get("HostName")) or None
        dns_name = normalize_fqdn(node.get("DNSName"))
        os_name = sanitize_plain_text(node.get("OS")) or None
        last_seen = sanitize_plain_text(node.get("LastSeen")) or None
        if last_seen and last_seen.startswith("0001-01-01"):
            last_seen = None
        last_handshake = sanitize_plain_text(node.get("LastHandshake")) or None
        if last_handshake and last_handshake.startswith("0001-01-01"):
            last_handshake = None

        raw_ips = node.get("TailscaleIPs")
        ts_ips: list[str] = []
        if isinstance(raw_ips, list):
            for raw_ip in raw_ips:
                nip = normalize_ip(raw_ip)
                if nip and nip.is_lan_eligible and nip.ip not in ts_ips:
                    ts_ips.append(nip.ip)

        primary_ip = next((ip for ip in ts_ips if ":" not in ip), ts_ips[0] if ts_ips else None)
        if not primary_ip:
            continue

        node_id = sanitize_plain_text(node.get("ID") or node_key)
        ts_online = bool(node.get("Online"))
        ts_active = bool(node.get("Active"))
        exit_node = bool(node.get("ExitNode") or node.get("ExitNodeOption"))
        tags = [sanitize_plain_text(t) for t in (node.get("Tags") or []) if sanitize_plain_text(t)]

        # NEVER set connected=True/False here — overlay online != physical LAN presence!
        clients.append(
            ClientObservation(
                source_id=source_id,
                observed_at=ts,
                client_id=f"ts:{node_id}",
                name=host_name or (dns_name.split(".", 1)[0] if dns_name else primary_ip),
                hostname=dns_name,
                ip=primary_ip,
                mac=None,
                connected=None,
                is_gateway=False,
                device_kind="overlay_peer",
                os_name=os_name,
                last_seen=last_seen,
                scope="overlay",
                provenance="observed",
            )
        )

        if dns_name:
            for ip_addr in ts_ips:
                rtype = "AAAA" if ":" in ip_addr else "A"
                dns_records.append(
                    DnsRecordObservation(
                        owner=dns_name,
                        record_type=rtype,
                        value=ip_addr,
                        source_id=source_id,
                        observed_at=ts,
                        origin="learned",
                        ttl=None,
                        enabled=True,
                        scope="overlay",
                        provenance="observed",
                        record_id=f"ts:dns:{node_id}:{rtype}:{ip_addr}",
                    )
                )

        # Detect Tailscale Funnel capability when advertised
        caps_list = node.get("CapMap") if isinstance(node.get("CapMap"), dict) else {}
        is_funnel = any("funnel" in str(k).lower() for k in caps_list) or bool(node.get("Funnel"))
        ep_kind = "funnel" if is_funnel else "overlay"
        ep_status = "online" if ts_online else "offline"

        overlay_peers.append(
            {
                "id": f"ts:{node_id}",
                "name": host_name,
                "dnsName": dns_name,
                "tailscaleIps": ts_ips,
                "os": os_name,
                "self": is_self,
                "online": ts_online,
                "active": ts_active,
                "exitNode": exit_node,
                "lastSeen": last_seen,
                "lastHandshake": last_handshake,
                "tags": tags,
                "scope": "overlay",
            }
        )
        overlay_endpoints.append(
            ExternalEndpointObservation(
                endpoint_id=f"ts:{node_id}",
                source_id=source_id,
                platform="tailscale",
                observed_at=ts,
                kind=ep_kind,
                hostname=dns_name,
                url=f"https://{dns_name}" if dns_name else None,
                status=ep_status,
                provenance="observed",
            )
        )

    return clients, dns_records, overlay_peers, overlay_endpoints


class TailscaleOverlayProvider(NetworkProvider):
    """Read-only ``tailscale status --json`` provider (strictly ``scope='overlay'``)."""

    def __init__(
        self,
        *,
        source_id: str = "overlay:tailscale",
        tailscale_binary: str | Path | None = None,
        timeout_s: float = TAILSCALE_TIMEOUT_S,
        runner: CommandRunner = _default_run_cli,
        which_fn: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self._source_id = source_id
        self._explicit_bin = str(tailscale_binary) if tailscale_binary else None
        self._timeout_s = float(timeout_s)
        self._runner = runner
        self._which_fn = which_fn

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def capabilities(self) -> tuple[str, ...]:
        return ("overlay_peers", "overlay_magicdns", "overlay_presence_isolated", "read_only")

    def _resolve_bin(self) -> str | None:
        if self._explicit_bin:
            return self._explicit_bin if os.access(self._explicit_bin, os.X_OK) else None
        return self._which_fn("tailscale")

    def probe(self) -> dict[str, Any]:
        ts_bin = self._resolve_bin()
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "available": bool(ts_bin),
            "tailscaleBinary": ts_bin,
            "capabilities": list(self.capabilities),
            "error": None if ts_bin else "tailscale_cli_not_installed",
        }

    def collect(self) -> ObservationBatch:
        started = utc_now_iso()
        ts_bin = self._resolve_bin()
        if not ts_bin:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="disabled",
                capabilities=self.capabilities,
                error="tailscale_cli_not_installed",
                observations=(),
            )

        rc, stdout, stderr = self._runner([ts_bin, "status", "--json"], self._timeout_s)
        if rc != 0:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="unreachable",
                capabilities=self.capabilities,
                error="tailscale_status_failed",
                observations=(),
            )

        try:
            payload = json.loads(stdout or "{}")
        except ValueError:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="unreachable",
                capabilities=self.capabilities,
                error="invalid_tailscale_json",
                observations=(),
            )

        backend_state = sanitize_plain_text(payload.get("BackendState"))
        if backend_state in ("Stopped", "NoState"):
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="disabled",
                capabilities=self.capabilities,
                error="tailscale_stopped",
                observations=(),
                metadata={"backendState": backend_state},
            )
        if backend_state == "NeedsLogin":
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="auth_failed",
                capabilities=self.capabilities,
                error="tailscale_needs_login",
                observations=(),
                metadata={"backendState": backend_state},
            )

        finished = utc_now_iso()
        clients, dns_records, overlay_peers, overlay_endpoints = parse_tailscale_status(
            payload,
            source_id=self.source_id,
            observed_at=finished,
        )
        tailnet = payload.get("CurrentTailnet") if isinstance(payload.get("CurrentTailnet"), dict) else {}
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=started,
            finished_at=finished,
            status="ok",
            capabilities=self.capabilities,
            observations=tuple((*clients, *dns_records, *overlay_endpoints)),
            metadata=_redact_metadata(
                {
                    "backendState": backend_state or "Running",
                    "magicDnsSuffix": normalize_fqdn(tailnet.get("MagicDNSSuffix")),
                    "overlayPeers": overlay_peers,
                    "overlayEndpoints": [ep.to_dict() for ep in overlay_endpoints],
                    "overlayOnlineCount": sum(1 for p in overlay_peers if p["online"]),
                    "overlayTotalCount": len(overlay_peers),
                }
            ),
        )


# Ergonomic alias matching architectural spec naming
TailscaleProvider = TailscaleOverlayProvider
