"""Read-only connector configuration loader for Lanarchy 1.0.

Reads optional non-secret connector definitions from
``$XDG_STATE_HOME/lanarchy/sources.json`` and wires the corresponding Phase 2/3
read-only providers into a ``ProviderRegistry``.

Security invariant:
  - ``sources.json`` holds ONLY non-secret connector definitions (URLs, host
    names, site names, paths to owner-only ``0600`` secret files).
  - Secrets are NEVER stored in ``sources.json`` or embedded in QML/snapshots;
    each provider loads its own credentials strictly from its ``0600`` file or
    CLI auth session (e.g. ``cf auth login``).
  - Cloudflare ALWAYS uses the ``cf`` CLI (never deprecated ``wrangler``).
"""
from __future__ import annotations

import json
import os
import shutil
import stat
from pathlib import Path
from typing import Any

import plugin_paths
from collectors.adguard import AdGuardConfig, AdGuardHomeProvider
from collectors.caddy import CaddyProxyProvider
from collectors.external import (
    CloudflareExternalProvider,
    ModalExternalProvider,
    TailscaleOverlayProvider,
)
from collectors.local_net import LocalDnsProvider, LocalNetworkProvider
from collectors.npm import NpmProxyProvider
from collectors.pihole_v6 import PiholeInstanceConfig, PiholeV6Provider
from collectors.providers import ProviderRegistry
from collectors.technitium import TechnitiumConfig, TechnitiumDnsProvider
from collectors.traefik import TraefikProxyProvider
from collectors.unifi_v1 import create_unifi_v1_providers

DEFAULT_SOURCES_FILENAME = "sources.json"
MAX_CONFIG_BYTES = 262_144  # 256 KiB ceiling for non-secret config reads


def default_sources_config_path() -> Path:
    """Return ``$XDG_STATE_HOME/lanarchy/sources.json``."""
    return plugin_paths.state_dir_path() / DEFAULT_SOURCES_FILENAME


def _read_bounded_json(path: Path, max_bytes: int = MAX_CONFIG_BYTES) -> dict[str, Any]:
    """Open a regular non-symlink file via O_NOFOLLOW, read at most max_bytes, parse dict."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return {}
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return {}
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, UnicodeDecodeError, ValueError):
        return {}
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def load_sources_config(path: Path | None = None) -> dict[str, Any]:
    """Load optional ``sources.json`` safely; returns ``{}`` when absent or invalid."""
    cfg_path = Path(path) if path is not None else default_sources_config_path()
    return _read_bounded_json(cfg_path)


def _as_list(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _expand_path(value: Any) -> Path | None:
    if not value:
        return None
    s = str(value).strip()
    if not s:
        return None
    return Path(os.path.expanduser(s))


def _state_file(name: str) -> Path:
    return plugin_paths.state_dir_path() / name


def _is_enabled(item: dict[str, Any]) -> bool:
    val = item.get("enabled", True)
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() not in ("false", "0", "no", "off")


def _detect_legacy_unifi_config() -> tuple[dict[str, Any] | None, Path | None]:
    """Auto-detect existing UniFi settings from user inventory + 0600 secrets."""
    secrets = _state_file("unifi-secrets.json")
    if not secrets.exists() or secrets.is_symlink():
        return None, None
    inv = _read_bounded_json(plugin_paths.inventory_path(), max_bytes=2 * 1024 * 1024)
    settings = inv.get("settings") if isinstance(inv, dict) else None
    unifi_cfg = settings.get("unifi") if isinstance(settings, dict) else None
    if isinstance(unifi_cfg, dict) and unifi_cfg.get("url"):
        return dict(unifi_cfg), secrets
    return None, None


def build_configured_registry(
    *,
    sources_path: Path | None = None,
    auto_detect: bool = True,
) -> ProviderRegistry:
    """Create a ProviderRegistry with passive local + configured read-only providers."""
    registry = ProviderRegistry()
    registry.register(LocalNetworkProvider())
    registry.register(LocalDnsProvider())

    cfg = load_sources_config(sources_path)
    state = plugin_paths.state_dir_path()

    # 1. DNS providers: Pi-hole v6, AdGuard Home, Technitium DNS
    for idx, item in enumerate(_as_list(cfg.get("pihole"))):
        if not _is_enabled(item) or not item.get("url"):
            continue
        inst_id = str(item.get("id") or item.get("instanceId") or item.get("name") or f"pihole{idx + 1}")
        secrets_path = _expand_path(item.get("secretsPath")) or (state / "pihole-secrets.json")
        pconf = PiholeInstanceConfig(
            instance_id=inst_id,
            url=str(item["url"]),
            name=str(item.get("name") or inst_id),
            resolver_ip=str(item["resolverIp"]) if item.get("resolverIp") else None,
            dns_port=int(item.get("dnsPort") or 53),
            source_id=str(item["sourceId"]) if item.get("sourceId") else f"pihole:{inst_id}",
            ca_file=str(_expand_path(item.get("caFile"))) if item.get("caFile") else None,
            fingerprint=str(item["fingerprint"]) if item.get("fingerprint") else None,
            tofu=bool(item.get("tofu", False)),
            secrets_path=secrets_path,
            default_domain=str(item["defaultDomain"]) if item.get("defaultDomain") else None,
        )
        registry.register(PiholeV6Provider(pconf))

    for idx, item in enumerate(_as_list(cfg.get("adguard"))):
        if not _is_enabled(item) or not item.get("url"):
            continue
        inst_id = str(item.get("id") or item.get("instanceId") or item.get("name") or f"adguard{idx + 1}")
        secrets_path = _expand_path(item.get("secretsPath")) or (state / "adguard-secrets.json")
        aconf = AdGuardConfig(
            instance_id=inst_id,
            url=str(item["url"]),
            name=str(item.get("name") or inst_id),
            resolver_ip=str(item["resolverIp"]) if item.get("resolverIp") else None,
            source_id=str(item["sourceId"]) if item.get("sourceId") else f"adguard:{inst_id}",
            ca_file=str(_expand_path(item.get("caFile"))) if item.get("caFile") else None,
            fingerprint=str(item["fingerprint"]) if item.get("fingerprint") else None,
            tofu=bool(item.get("tofu", False)),
            secrets_path=secrets_path,
        )
        registry.register(AdGuardHomeProvider(aconf))

    for idx, item in enumerate(_as_list(cfg.get("technitium"))):
        if not _is_enabled(item) or not item.get("url"):
            continue
        inst_id = str(item.get("id") or item.get("instanceId") or item.get("name") or f"technitium{idx + 1}")
        secrets_path = _expand_path(item.get("secretsPath")) or (state / "technitium-secrets.json")
        zones = tuple(str(z) for z in (item.get("zones") or ()) if z)
        tconf = TechnitiumConfig(
            instance_id=inst_id,
            url=str(item["url"]),
            name=str(item.get("name") or inst_id),
            resolver_ip=str(item["resolverIp"]) if item.get("resolverIp") else None,
            source_id=str(item["sourceId"]) if item.get("sourceId") else f"technitium:{inst_id}",
            zones=zones,
            ca_file=str(_expand_path(item.get("caFile"))) if item.get("caFile") else None,
            fingerprint=str(item["fingerprint"]) if item.get("fingerprint") else None,
            tofu=bool(item.get("tofu", False)),
            secrets_path=secrets_path,
        )
        registry.register(TechnitiumDnsProvider(tconf))

    # 2. Reverse-proxy providers: Caddy, Traefik, Nginx Proxy Manager
    for idx, item in enumerate(_as_list(cfg.get("caddy"))):
        if not _is_enabled(item) or not item.get("endpoint"):
            continue
        sid = str(item.get("sourceId") or (f"proxy:caddy" if idx == 0 else f"proxy:caddy:{idx + 1}"))
        registry.register(
            CaddyProxyProvider(
                endpoint=str(item["endpoint"]),
                source_id=sid,
                proxy_host_ip=str(item["proxyHostIp"]) if item.get("proxyHostIp") else None,
                allow_non_loopback_http=bool(item.get("allowNonLoopbackHttp", False)),
                ca_file=str(_expand_path(item.get("caFile"))) if item.get("caFile") else None,
                fingerprint=str(item["fingerprint"]) if item.get("fingerprint") else None,
                ssh_export_path=str(item["sshExportPath"]) if item.get("sshExportPath") else None,
            )
        )

    for idx, item in enumerate(_as_list(cfg.get("traefik"))):
        if not _is_enabled(item) or not item.get("url"):
            continue
        sid = str(item.get("sourceId") or (f"proxy:traefik" if idx == 0 else f"proxy:traefik:{idx + 1}"))
        registry.register(
            TraefikProxyProvider(
                url=str(item["url"]),
                source_id=sid,
                proxy_host_ip=str(item["proxyHostIp"]) if item.get("proxyHostIp") else None,
                secrets_path=_expand_path(item.get("secretsPath")) or (state / "traefik-secrets.json"),
                ca_file=str(_expand_path(item.get("caFile"))) if item.get("caFile") else None,
                fingerprint=str(item["fingerprint"]) if item.get("fingerprint") else None,
            )
        )

    for idx, item in enumerate(_as_list(cfg.get("npm"))):
        if not _is_enabled(item) or not item.get("url"):
            continue
        sid = str(item.get("sourceId") or (f"proxy:npm" if idx == 0 else f"proxy:npm:{idx + 1}"))
        registry.register(
            NpmProxyProvider(
                url=str(item["url"]),
                source_id=sid,
                proxy_host_ip=str(item["proxyHostIp"]) if item.get("proxyHostIp") else None,
                secrets_path=_expand_path(item.get("secretsPath")) or (state / "npm-secrets.json"),
                ca_file=str(_expand_path(item.get("caFile"))) if item.get("caFile") else None,
                fingerprint=str(item["fingerprint"]) if item.get("fingerprint") else None,
            )
        )

    # 3. Network controller: UniFi Integration v1 (explicit or auto-detected from inventory.json)
    unifi_items = _as_list(cfg.get("unifi"))
    if unifi_items:
        for item in unifi_items:
            if not _is_enabled(item) or not item.get("url"):
                continue
            secrets_path = _expand_path(item.get("secretsPath")) or (state / "unifi-secrets.json")
            net_p, dns_p = create_unifi_v1_providers(config=item, secrets_path=secrets_path)
            registry.register(net_p)
            registry.register(dns_p)
    elif auto_detect:
        legacy_u, legacy_secrets = _detect_legacy_unifi_config()
        if legacy_u and legacy_secrets:
            net_p, dns_p = create_unifi_v1_providers(config=legacy_u, secrets_path=legacy_secrets)
            registry.register(net_p)
            registry.register(dns_p)

    # 4. External edge providers: Cloudflare (cf CLI), Modal, Tailscale
    cf_cfg = cfg.get("cloudflare")
    if isinstance(cf_cfg, dict):
        if _is_enabled(cf_cfg):
            registry.register(
                CloudflareExternalProvider(
                    profile=str(cf_cfg["profile"]) if cf_cfg.get("profile") else None,
                    include_tunnels=bool(cf_cfg.get("includeTunnels", True)),
                    include_pages=bool(cf_cfg.get("includePages", False)),
                    secrets_path=_expand_path(cf_cfg.get("secretsPath")) or (state / "cloudflare-secrets.json"),
                    account_id=str(cf_cfg["accountId"]) if cf_cfg.get("accountId") else None,
                    workers_subdomain=str(cf_cfg["workersSubdomain"]) if cf_cfg.get("workersSubdomain") else None,
                )
            )
    elif auto_detect:
        cf_probe = CloudflareExternalProvider(secrets_path=state / "cloudflare-secrets.json")
        if cf_probe.probe().get("available"):
            registry.register(cf_probe)

    modal_cfg = cfg.get("modal")
    if isinstance(modal_cfg, dict):
        if _is_enabled(modal_cfg):
            registry.register(
                ModalExternalProvider(
                    environment=str(modal_cfg["environment"]) if modal_cfg.get("environment") else None,
                    modal_toml_path=_expand_path(modal_cfg.get("modalTomlPath")),
                    include_stopped=bool(modal_cfg.get("includeStopped", False)),
                )
            )
    elif auto_detect:
        modal_toml = Path.home() / ".modal.toml"
        if shutil.which("modal") or modal_toml.exists():
            registry.register(ModalExternalProvider())

    ts_cfg = cfg.get("tailscale")
    if isinstance(ts_cfg, dict):
        if _is_enabled(ts_cfg):
            registry.register(TailscaleOverlayProvider())
    elif auto_detect and shutil.which("tailscale"):
        registry.register(TailscaleOverlayProvider())

    return registry
