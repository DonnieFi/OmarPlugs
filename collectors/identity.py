"""Canonical Host, Interface, and Address identity engine for Lanarchy 1.0.

Replaces fragmented presentation buckets with a single evidence-driven canonical
model:
  - Normalizes FQDNs, IPv4/IPv6 addresses (via stdlib ipaddress), and MACs.
  - Detects locally-administered / randomized MACs (second hex digit in
    {'2','6','a','e'}), never guesses vendor from them, and never merges two
    concurrently online MACs.
  - Demotes junk/placeholder names (including Home Assistant 32-hex .local
    UUIDs, hex/UUID blobs, ISP PTRs, UNIX?, unknown device, '—') to technical
    aliases and extracts sanitized mDNS friendly names with full \\DDD unescaping.
  - Excludes virtual/container interfaces and link-local/multicast/loopback
    addresses from physical LAN host inventory.
  - Implements an honest, evidence-weighted presence model where ICMP timeout
    and neighbor STALE never mark a host offline.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable

from collectors.providers import (
    ClientObservation,
    DhcpLeaseObservation,
    DnsRecordObservation,
    InterfaceObservation,
    MdnsObservation,
    NeighborObservation,
    ObservationBatch,
    ProxyRouteObservation,
    ResolverStatusObservation,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# Virtual interface & address classification
# ---------------------------------------------------------------------------

VIRTUAL_INTERFACE_EXACT: frozenset[str] = frozenset({"lo"})
VIRTUAL_INTERFACE_PREFIXES: tuple[str, ...] = (
    "docker",
    "br-",
    "veth",
    "virbr",
    "podman",
    "cni",
    "flannel",
    "lxc",
    "lxd",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zt",
    "utun",
    "cali",
    "kube",
)

OVERLAY_V4_NET = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_V6_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")

# Verified globally-administered OUI prefixes only. NEVER consulted for
# locally-administered / randomized MACs.
MAC_VENDORS: dict[str, str] = {
    "00:0e:58": "Sonos",
    "5c:aa:fd": "Sonos",
    "b8:e9:37": "Sonos",
    "dc:a6:32": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "28:cd:c1": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "d8:b3:70": "Ubiquiti",
    "74:ac:b9": "Ubiquiti",
    "e0:63:da": "Ubiquiti",
    "18:e8:29": "Ubiquiti",
    "78:8a:20": "Ubiquiti",
    "f0:9f:c2": "Ubiquiti",
    "fc:ec:da": "Ubiquiti",
    "84:a9:3e": "HP",
    "8c:dc:d4": "HP",
    "ec:8e:b5": "HP",
    "d8:13:2a": "Espressif",
    "04:83:08": "Espressif",
    "44:bd:8d": "Espressif",
    "24:6f:28": "Espressif",
    "30:ae:a4": "Espressif",
    "00:11:32": "Synology",
    "90:09:d0": "Synology",
    "18:c0:4d": "Gigabyte",
    "00:23:24": "G-PRO",
    "52:54:00": "QEMU/KVM",
    "bc:24:11": "Proxmox",
    "00:15:5d": "Hyper-V",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
}

IOT_VENDORS: frozenset[str] = frozenset({"Sonos", "Espressif"})

# ---------------------------------------------------------------------------
# Junk, placeholder, UUID, and noise patterns
# ---------------------------------------------------------------------------

PLACEHOLDER_NAMES: frozenset[str] = frozenset(
    {
        "",
        "-",
        "--",
        "—",
        "–",
        "?",
        "...",
        "n/a",
        "na",
        "none",
        "null",
        "unknown",
        "unknown device",
        "unknown host",
        "unix?",
        "unix",
        "linux?",
        "windows?",
        "host",
        "device",
        "client",
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "broadcasthost",
        "broadcast",
        "_gateway",
        "_outbound",
    }
)

GENERIC_HOSTNAMES: frozenset[str] = frozenset(
    {
        "iphone",
        "ipad",
        "ipod",
        "apple-watch",
        "applewatch",
        "macbook",
        "macbook-pro",
        "macbook-air",
        "android",
        "galaxy",
        "pixel",
        "chromecast",
        "home",
        "printer",
        "router",
        "gateway",
        "switch",
        "ap",
        "esphome",
    }
)

_HA_UUID_RE = re.compile(r"^[0-9a-f]{32}(?:\.local)?$", re.I)
_UUID_HYPHEN_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\.local)?$",
    re.I,
)
_LONG_HEX_RE = re.compile(r"^[0-9a-f]{12,}(?:\.local)?$", re.I)
_HEX_SUFFIX_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*[_-][0-9a-f]{12,}(?:\.local)?$", re.I)
_HEX_PREFIX_ADDON_RE = re.compile(r"^[0-9a-f]{8}-[a-z0-9_-]+$", re.I)
_HP_MAC_HOST_RE = re.compile(r"^hp[0-9a-f]{12}(?:\.local)?$", re.I)
_ANDROID_SERIAL_HOST_RE = re.compile(r"^android_[a-z0-9]{6,}(?:\.local)?$", re.I)
_MAC_PLAIN_RE = re.compile(r"^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)
_MAC_COMPACT_RE = re.compile(r"^[0-9a-f]{12}$", re.I)
_SONOS_RINCON_RE = re.compile(
    r"^(?:sonos)?RINCON_(?P<mac>[0-9a-f]{12})[0-9a-f]*(?:@(?P<room>.+))?$",
    re.I,
)
_SONOS_HOST_RE = re.compile(r"^sonos-(?P<mac>[0-9a-f]{12})(?:\.local)?$", re.I)
_BRACKET_MAC_RE = re.compile(r"\s*\[(?P<mac>(?:[0-9a-f]{2}:){5}[0-9a-f]{2})\]\s*$", re.I)
_BRACKET_HEX6_RE = re.compile(r"\s*\[[0-9a-f]{4,8}\]\s*$", re.I)
_SERIALISH_RE = re.compile(
    r"^(?:[A-Za-z]+[_-])?(?=[A-Z0-9_-]*\d)(?=[A-Z0-9_-]*[A-Z])[A-Z0-9_-]{6,}$"
)
_OPAQUE_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{28,}$")
_ISP_PTR_RE = re.compile(
    r"^(?:c|cpe|pool|dyn|dynamic|dhcp|dsl|adsl|cable|host|ip|static)[-_.]"
    r"\d{1,3}[-_.]\d{1,3}[-_.]\d{1,3}[-_.]\d{1,3}\.",
    re.I,
)
_DASHED_IP_PTR_RE = re.compile(
    r"^\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}\.[a-z0-9.-]+\.[a-z]{2,}$",
    re.I,
)
_AVAHI_ESCAPE_RE = re.compile(r"\\(\d{3}|[\\.;])")

_IOT_SERVICES: frozenset[str] = frozenset(
    {
        "_sonos._tcp",
        "_androidtvremote2._tcp",
        "_googlecast._tcp",
        "_esphomelib._tcp",
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_uscans._tcp",
        "_uscan._tcp",
        "_pdl-datastream._tcp",
        "_spotify-connect._tcp",
        "_airplay._tcp",
        "_raop._tcp",
    }
)
_SERVER_SERVICES: frozenset[str] = frozenset(
    {
        "_ssh._tcp",
        "_sftp-ssh._tcp",
        "_smb._tcp",
        "_nfs._tcp",
        "_home-assistant._tcp",
    }
)
_PERSONAL_SERVICES: frozenset[str] = frozenset(
    {
        "_companion-link._tcp",
        "_apple-mobdev2._tcp",
    }
)
_NOISE_MDNS_SERVICES: frozenset[str] = frozenset(
    {
        "_googcrossdevice._tcp",
        "_googlezone._tcp",
        "_meshcop._udp",
        "_ghp._tcp",
    }
)

# ---------------------------------------------------------------------------
# Sanitization & Avahi/mDNS unescaping
# ---------------------------------------------------------------------------


def sanitize_plain_text(value: object) -> str:
    """Return a Text.PlainText-safe string with control/format chars stripped."""
    raw = str(value if value is not None else "")
    if not raw:
        return ""
    cleaned: list[str] = []
    for ch in raw:
        if ch in ("\t", "\n", "\r"):
            cleaned.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf"):
            continue
        cleaned.append(ch)
    return re.sub(r"\s+", " ", "".join(cleaned)).strip()


def unescape_mdns_text(text: str | None) -> str:
    """Decode Avahi parsable escape sequences and return PlainText-safe UTF-8.

    Avahi (avahi-common/domain.c) escapes non-ASCII and special bytes as three
    decimal digits ``\\DDD`` (000..255), plus ``\\\\``, ``\\.``, and ``\\;``.
    Reconstructing raw bytes before UTF-8 decoding handles both ASCII escapes
    (``\\032`` space, ``\\040`` ``(``, ``\\041`` ``)``, ``\\091`` ``[``,
    ``\\093`` ``]``, ``\\064`` ``@``, ``\\039`` ``'``, ``\\058`` ``:``) and
    multi-byte UTF-8 names (e.g. ``\\226\\128\\153`` -> ``’``).
    """
    raw = str(text or "")
    if not raw:
        return ""
    buf = bytearray()
    pos = 0
    for match in _AVAHI_ESCAPE_RE.finditer(raw):
        start, end = match.span()
        if start > pos:
            buf.extend(raw[pos:start].encode("utf-8", errors="replace"))
        token = match.group(1)
        if len(token) == 3 and token.isdigit():
            val = int(token, 10)
            if 0 <= val <= 255:
                buf.append(val)
            else:
                buf.extend(match.group(0).encode("utf-8"))
        else:
            buf.extend(token.encode("utf-8"))
        pos = end
    if pos < len(raw):
        buf.extend(raw[pos:].encode("utf-8", errors="replace"))
    decoded = buf.decode("utf-8", errors="replace")
    return sanitize_plain_text(decoded)


avahi_unescape = unescape_mdns_text


# ---------------------------------------------------------------------------
# Normalization primitives
# ---------------------------------------------------------------------------


def is_virtual_interface(name: object) -> bool:
    """True for loopback, container, bridge, tunnel, and VPN virtual interfaces."""
    ifname = sanitize_plain_text(name).lower()
    if not ifname:
        return False
    if ifname in VIRTUAL_INTERFACE_EXACT:
        return True
    return ifname.startswith(VIRTUAL_INTERFACE_PREFIXES)


def normalize_fqdn(name: object) -> str | None:
    """Normalize a DNS name: lowercase, strip trailing dot, IDNA A-label."""
    cleaned = sanitize_plain_text(name)
    if not cleaned or " " in cleaned:
        return None
    stripped = cleaned.rstrip(".")
    if not stripped:
        return None
    labels = stripped.split(".")
    out_labels: list[str] = []
    for idx, label in enumerate(labels):
        if not label:
            return None
        if label == "*" and idx == 0:
            out_labels.append("*")
            continue
        low = label.lower()
        if low.startswith("_"):
            # Preserve DNS-SD / SRV underscore prefixes as ASCII lowercase.
            if not all(33 <= ord(c) < 127 for c in low):
                return None
            out_labels.append(low)
            continue
        try:
            encoded = low.encode("idna").decode("ascii")
        except UnicodeError:
            return None
        out_labels.append(encoded)
    return ".".join(out_labels)


@dataclass(frozen=True)
class NormalizedIP:
    """Canonical representation and scope classification of an IP address."""

    ip: str
    family: str  # "ipv4" | "ipv6"
    scope: str  # "lan" | "overlay" | "link_local" | "multicast" | "loopback" | "public" | "unspecified"
    zone: str | None = None
    is_loopback: bool = False
    is_link_local: bool = False
    is_multicast: bool = False
    is_unspecified: bool = False
    is_broadcast: bool = False
    is_overlay: bool = False

    @property
    def is_lan_eligible(self) -> bool:
        """True if this address belongs in physical LAN/overlay host inventory."""
        return not (
            self.is_loopback
            or self.is_link_local
            or self.is_multicast
            or self.is_unspecified
            or self.is_broadcast
        )


def normalize_ip(addr: object) -> NormalizedIP | None:
    """Parse and canonicalize an IPv4 or IPv6 address via stdlib ipaddress."""
    raw = sanitize_plain_text(addr)
    if not raw:
        return None
    zone: str | None = None
    if "%" in raw:
        raw, zone = raw.split("%", 1)
        zone = zone.strip() or None
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return None

    canonical = str(ip_obj)
    family = "ipv4" if ip_obj.version == 4 else "ipv6"
    is_loopback = ip_obj.is_loopback
    is_link_local = ip_obj.is_link_local
    is_multicast = ip_obj.is_multicast
    is_unspecified = ip_obj.is_unspecified
    is_broadcast = family == "ipv4" and canonical == "255.255.255.255"
    is_overlay = (
        (family == "ipv4" and ip_obj in OVERLAY_V4_NET)
        or (family == "ipv6" and ip_obj in TAILSCALE_V6_NET)
    )

    if is_loopback:
        scope = "loopback"
    elif is_link_local:
        scope = "link_local"
    elif is_multicast:
        scope = "multicast"
    elif is_unspecified or is_broadcast:
        scope = "unspecified"
    elif is_overlay:
        scope = "overlay"
    elif ip_obj.is_private:
        scope = "lan"
    else:
        scope = "public"

    return NormalizedIP(
        ip=canonical,
        family=family,
        scope=scope,
        zone=zone,
        is_loopback=is_loopback,
        is_link_local=is_link_local,
        is_multicast=is_multicast,
        is_unspecified=is_unspecified,
        is_broadcast=is_broadcast,
        is_overlay=is_overlay,
    )


def normalize_mac(mac: object) -> str | None:
    """Normalize a unicast MAC to lowercase colon-separated form.

    Rejects all-zero, all-FF (broadcast), and multicast MACs (LSB of first
    octet set). Accepts colon-separated, hyphen-separated, or 12-hex compact.
    """
    raw = sanitize_plain_text(mac).lower()
    if not raw:
        return None
    if _MAC_PLAIN_RE.match(raw):
        norm = raw.replace("-", ":")
    elif _MAC_COMPACT_RE.match(raw):
        norm = ":".join(raw[i : i + 2] for i in range(0, 12, 2))
    else:
        return None
    if norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    first_octet = int(norm[:2], 16)
    if first_octet & 0x01:
        # Multicast bit set — not a valid unicast host interface address.
        return None
    return norm


def is_randomized_mac(mac: object) -> bool:
    """True when MAC is a valid locally-administered (private/randomized) MAC.

    RFC 9724 / IEEE 802: bit 1 of the first octet is 1, so for valid unicast
    MACs (bit 0 == 0) the second hex digit is in {'2', '6', 'a', 'e'}.
    """
    norm = normalize_mac(mac)
    if not norm:
        return False
    return norm[1] in {"2", "6", "a", "e"}


def lookup_mac_vendor(mac: object) -> str | None:
    """Look up verified hardware vendor OUI. NEVER guesses for randomized MACs."""
    norm = normalize_mac(mac)
    if not norm or is_randomized_mac(norm):
        return None
    return MAC_VENDORS.get(norm[:8])


# ---------------------------------------------------------------------------
# Junk / placeholder name filters & mDNS friendly-name extraction
# ---------------------------------------------------------------------------


def is_ha_uuid_hostname(name: object) -> bool:
    """True for 32-hex Home Assistant .local UUID host targets."""
    s = sanitize_plain_text(name).rstrip(".")
    return bool(s) and bool(_HA_UUID_RE.match(s))


def is_isp_ptr(name: object) -> bool:
    """True for synthetic ISP reverse DNS names like c-24-1-2-3.hsd1.isp.net."""
    s = sanitize_plain_text(name).rstrip(".")
    if not s:
        return False
    return bool(_ISP_PTR_RE.match(s) or _DASHED_IP_PTR_RE.match(s))


def _is_serialish(text: str) -> bool:
    if not text or " " in text:
        return False
    base = text.removesuffix(".local")
    if not _SERIALISH_RE.match(base):
        return False
    # Check the suffix after any '_' or '-' or the whole token for dense mixed upper+digits
    part = base.split("_", 1)[-1] if "_" in base else base
    digits = sum(c.isdigit() for c in part)
    uppers = sum(c.isupper() for c in part)
    return digits >= 2 and uppers >= 3 and len(part) >= 6


def is_junk_or_placeholder_name(name: object) -> bool:
    """True if a string must be demoted to a technical alias, never a display name."""
    s = sanitize_plain_text(name)
    if not s:
        return True
    low = s.rstrip(".").lower()
    if low in PLACEHOLDER_NAMES:
        return True
    if low.endswith("?"):
        return True
    if _HA_UUID_RE.match(low) or _UUID_HYPHEN_RE.match(low) or _LONG_HEX_RE.match(low):
        return True
    if (
        _HEX_SUFFIX_RE.match(low)
        or _HEX_PREFIX_ADDON_RE.match(low)
        or _HP_MAC_HOST_RE.match(low)
        or _ANDROID_SERIAL_HOST_RE.match(low)
    ):
        return True
    if _SONOS_HOST_RE.match(low):
        return True
    sonos = _SONOS_RINCON_RE.match(s)
    if sonos and not (sonos.group("room") or "").strip():
        return True
    if _MAC_PLAIN_RE.match(low) or _MAC_COMPACT_RE.match(low):
        return True
    if normalize_ip(s) is not None:
        return True
    if is_isp_ptr(low):
        return True
    if _is_serialish(s):
        return True
    if " " not in s and _OPAQUE_BASE64_RE.match(s):
        # High-entropy opaque token (e.g. Google CrossDevice pairing key)
        has_upper = any(c.isupper() for c in s)
        has_lower = any(c.islower() for c in s)
        has_digit = any(c.isdigit() for c in s)
        if (has_upper and has_lower and has_digit) or "/" in s or "+" in s:
            return True
    return False


def short_dns_label(fqdn: str) -> str:
    """Extract the human-facing leftmost label of a local FQDN."""
    norm = normalize_fqdn(fqdn) or sanitize_plain_text(fqdn).lower().rstrip(".")
    return norm.split(".", 1)[0] if norm else ""


def extract_mac_from_mdns(obs: MdnsObservation) -> str | None:
    """Extract a unicast MAC from an mDNS observation if embedded cleanly."""
    if obs.mac:
        m = normalize_mac(obs.mac)
        if m:
            return m
    bracket = _BRACKET_MAC_RE.search(obs.instance_name or "")
    if bracket:
        m = normalize_mac(bracket.group("mac"))
        if m:
            return m
    txt = obs.txt or {}
    for key in ("mac", "MAC", "hwaddr"):
        if key in txt:
            m = normalize_mac(txt[key])
            if m:
                return m
    sonos = _SONOS_RINCON_RE.match(obs.instance_name or "")
    if sonos:
        m = normalize_mac(sonos.group("mac"))
        if m:
            return m
    if obs.host_target:
        sh = _SONOS_HOST_RE.match(obs.host_target.rstrip("."))
        if sh:
            m = normalize_mac(sh.group("mac"))
            if m:
                return m
    return None


def extract_mdns_friendly_name(obs: MdnsObservation) -> tuple[str | None, int]:
    """Return ``(friendly_name, quality_rank)`` from an mDNS observation.

    Higher rank wins when one host advertises multiple mDNS services (e.g.
    Home Assistant advertising both ``_home-assistant._tcp`` and an add-on's
    ``_esphomebuilder._tcp``, or an Android TV advertising both
    ``_androidtvremote2._tcp`` and ``_googcrossdevice._tcp``).
    """
    stype = (obs.service_type or "").strip().lower()
    instance = sanitize_plain_text(obs.instance_name)
    txt = {str(k).lower(): sanitize_plain_text(v) for k, v in (obs.txt or {}).items()}

    # 1. Home Assistant: never use 32-hex <uuid>.local; use location_name / instance.
    if stype == "_home-assistant._tcp":
        loc = txt.get("location_name") or txt.get("friendly_name") or instance
        if loc and not is_junk_or_placeholder_name(loc):
            if "home assistant" in loc.lower():
                return loc, 100
            return f"Home Assistant · {loc}", 100
        return "Home Assistant", 95

    # 2. Sonos room name hidden after '@' in RINCON_<mac>01400@Room
    if stype == "_sonos._tcp":
        m = _SONOS_RINCON_RE.match(instance)
        if m and m.group("room"):
            room = sanitize_plain_text(m.group("room"))
            if room and not is_junk_or_placeholder_name(room):
                return room, 95

    # 3. Android TV / Chromecast: prefer TXT fn or clean _androidtvremote2 instance
    if stype in ("_androidtvremote2._tcp", "_googlecast._tcp"):
        fn = txt.get("fn")
        if fn and not is_junk_or_placeholder_name(fn):
            return fn, 90
        if stype == "_androidtvremote2._tcp" and instance and not is_junk_or_placeholder_name(instance):
            return instance, 88
        md = txt.get("md")
        if md and not is_junk_or_placeholder_name(md):
            return md, 55
        return None, 0

    # 4. ESPHome devices (not HA addons)
    if stype == "_esphomelib._tcp":
        fn = txt.get("friendly_name")
        if fn and not is_junk_or_placeholder_name(fn):
            return fn, 85
        if instance and not is_junk_or_placeholder_name(instance):
            return instance, 80
        return None, 0

    # 5. Printers / scanners
    if stype in ("_ipps._tcp", "_ipp._tcp", "_printer._tcp", "_uscans._tcp", "_uscan._tcp"):
        ty = txt.get("ty")
        if ty:
            ty_clean = _BRACKET_HEX6_RE.sub("", ty).strip()
            if ty_clean and not is_junk_or_placeholder_name(ty_clean):
                return ty_clean, 82
        cleaned = _BRACKET_HEX6_RE.sub("", instance).strip()
        if cleaned and not is_junk_or_placeholder_name(cleaned):
            return cleaned, 78
        return None, 0

    # 6. Workstations / SSH / SMB
    if stype in ("_workstation._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_smb._tcp"):
        cleaned = _BRACKET_MAC_RE.sub("", instance).strip()
        if cleaned and not is_junk_or_placeholder_name(cleaned):
            return cleaned, 75
        return None, 0

    # 7. Apple companion / AirPlay
    if stype in ("_companion-link._tcp", "_airplay._tcp", "_raop._tcp"):
        cleaned = _BRACKET_MAC_RE.sub("", instance).strip()
        if cleaned and not is_junk_or_placeholder_name(cleaned):
            return cleaned, 70
        return None, 0

    # 8. Suppress noisy pairing/mesh services unless they carry a clean TXT fn
    if stype in _NOISE_MDNS_SERVICES:
        fn = txt.get("fn")
        if fn and not is_junk_or_placeholder_name(fn):
            return fn, 40
        return None, 0

    # 9. Generic fallback (demote HA add-ons like esphomebuilder below HA itself)
    is_addon = txt.get("ha_addon") == "1"
    for key in ("location_name", "friendly_name", "fn", "ty", "md"):
        val = txt.get(key)
        if val and not is_junk_or_placeholder_name(val):
            return val, (25 if is_addon else 60)
    cleaned = _BRACKET_HEX6_RE.sub("", _BRACKET_MAC_RE.sub("", instance)).strip()
    if cleaned and not is_junk_or_placeholder_name(cleaned):
        return cleaned, (20 if is_addon else 50)
    return None, 0


# ---------------------------------------------------------------------------
# Honest presence model
# ---------------------------------------------------------------------------

STRONG_POSITIVE_SIGNALS: frozenset[str] = frozenset(
    {
        "local_host",
        "neighbor_reachable",
        "unifi_connected",
        "tcp_reachable",
        "icmp_reply",
        "recent_query_strong",
    }
)
MEDIUM_POSITIVE_SIGNALS: frozenset[str] = frozenset(
    {
        "neighbor_stale",
        "neighbor_delay",
        "neighbor_probe",
        "neighbor_permanent",
        "mdns_resolved",
        "dhcp_active_lease",
        "recent_query",
    }
)
CAPABLE_NEGATIVE_SIGNALS: frozenset[str] = frozenset(
    {
        "capable_source_absent",
        "arp_probe_failed_repeated",
    }
)


def evaluate_presence(evidence: Iterable[dict[str, Any]]) -> str:
    """Compute honest presence state from weighted evidence.

    Guarantees:
      - ICMP timeout (``icmp_timeout``) NEVER marks a host ``offline``.
      - Neighbor ``STALE`` / ``DELAY`` / ``PROBE`` NEVER marks a host ``offline``.
      - Single passive neighbor ``FAILED`` NEVER marks a host ``offline``.
      - Positive evidence always beats stale/negative signals.
    """
    signals = {str(e.get("signal") or "") for e in evidence if isinstance(e, dict)}
    if signals & STRONG_POSITIVE_SIGNALS:
        return "online"
    if signals & MEDIUM_POSITIVE_SIGNALS:
        return "seen_recently"
    if signals & CAPABLE_NEGATIVE_SIGNALS:
        return "offline"
    return "unknown"


# ---------------------------------------------------------------------------
# Display-name resolution (strict priority order)
# ---------------------------------------------------------------------------


def select_display_name(
    *,
    user_alias: str | None = None,
    verified_hostnames: Iterable[str] = (),
    local_dns_names: Iterable[str] = (),
    mdns_friendly_names: Iterable[tuple[str, int]] = (),
    vendor: str | None = None,
    randomized_mac: bool = False,
    primary_ip: str | None = None,
    primary_mac: str | None = None,
) -> tuple[str, str]:
    """Select ``(display_name, source_tier)`` using strict priority order:

    1. user alias
    2. verified hostname / client name
    3. reliable local DNS
    4. sanitized mDNS friendly name
    5. verified vendor + IP (only when MAC is NOT randomized)
    6. full IP
    7. full MAC

    Never returns ``UNIX?``, ``unknown device``, raw hex UUID blobs, or ``—``.
    """
    # 1. User alias
    alias = sanitize_plain_text(user_alias)
    if alias and not is_junk_or_placeholder_name(alias):
        return alias, "user_alias"

    # 2. Verified hostname / client name
    for raw in verified_hostnames:
        cand = sanitize_plain_text(raw)
        if not cand or is_junk_or_placeholder_name(cand):
            continue
        # Strip .local / domain suffix for clean display when single-word hostname
        label = cand.split(".", 1)[0] if (" " not in cand and "." in cand) else cand
        if label and not is_junk_or_placeholder_name(label):
            return label, "verified_hostname"

    # 3. Reliable local DNS (non-ISP, non-junk)
    for raw in local_dns_names:
        fqdn = normalize_fqdn(raw)
        if not fqdn or is_junk_or_placeholder_name(fqdn):
            continue
        label = short_dns_label(fqdn)
        if label and not is_junk_or_placeholder_name(label):
            return label, "local_dns"

    # 4. Sanitized mDNS friendly name (highest quality rank wins)
    ranked = sorted(
        (
            (rank, sanitize_plain_text(name))
            for name, rank in mdns_friendly_names
            if name
        ),
        key=lambda item: (-item[0], item[1].lower()),
    )
    for _rank, cand in ranked:
        if cand and not is_junk_or_placeholder_name(cand):
            return cand, "mdns_friendly"

    # 5. Verified vendor + IP (strictly forbidden for randomized MACs)
    clean_vendor = sanitize_plain_text(vendor) if not randomized_mac else ""
    clean_ip = sanitize_plain_text(primary_ip)
    if clean_vendor and clean_ip:
        return f"{clean_vendor} {clean_ip}", "vendor_ip"

    # 6. Full IP
    if clean_ip:
        return clean_ip, "ip"

    # 7. Full MAC
    clean_mac = normalize_mac(primary_mac)
    if clean_mac:
        return clean_mac, "mac"

    return "unidentified-endpoint", "ip"


# ---------------------------------------------------------------------------
# Canonical host identity engine
# ---------------------------------------------------------------------------


def _stable_id(prefix: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}:{digest}"


class _HostAccumulator:
    """Internal mutable workspace assembled during one identity resolution pass."""

    def __init__(self, temp_key: str, observed_at: str) -> None:
        self.temp_key = temp_key
        self.is_local_host: bool = False
        self.is_gateway: bool = False
        self.is_resolver: bool = False
        self.is_proxy_edge: bool = False
        self.macs: dict[str, dict[str, Any]] = {}  # mac -> iface metadata
        self.local_ifaces: dict[str, dict[str, Any]] = {}  # ifname -> iface metadata
        self.addresses: dict[str, dict[str, Any]] = {}  # canonical ip -> addr metadata
        self.verified_hostnames: list[str] = []
        self.local_dns_names: list[str] = []
        self.mdns_friendly: list[tuple[str, int]] = []
        self.aliases: dict[tuple[str, str], dict[str, Any]] = {}
        self.evidence: list[dict[str, Any]] = []
        self.services: dict[tuple[str, str, int | None], dict[str, Any]] = {}
        self.source_ids: set[str] = set()
        self.provenances: set[str] = set()
        self.explicit_vendor: str | None = None
        self.device_kinds: set[str] = set()
        self.first_seen: str = observed_at
        self.last_seen: str = observed_at

    def touch(self, ts: str, source_id: str, provenance: str) -> None:
        if ts:
            if not self.first_seen or ts < self.first_seen:
                self.first_seen = ts
            if not self.last_seen or ts > self.last_seen:
                self.last_seen = ts
        if source_id:
            self.source_ids.add(source_id)
        if provenance:
            self.provenances.add(provenance)

    def add_alias(self, value: str, kind: str, source_id: str, *, demoted: bool = False) -> None:
        clean = sanitize_plain_text(value)
        if not clean:
            return
        key = (clean.lower(), kind)
        existing = self.aliases.get(key)
        if existing is None:
            self.aliases[key] = {
                "value": clean,
                "kind": kind,
                "sourceId": source_id,
                "demoted": bool(demoted),
            }
        elif not demoted and existing["demoted"]:
            existing["demoted"] = False

    def add_address(
        self,
        nip: NormalizedIP,
        *,
        source_id: str,
        observed_at: str,
        provenance: str,
        prefix_len: int | None = None,
        temporary: bool = False,
        iface_key: str | None = None,
    ) -> None:
        if not nip.is_lan_eligible:
            return
        existing = self.addresses.get(nip.ip)
        if existing is None:
            self.addresses[nip.ip] = {
                "ip": nip.ip,
                "family": nip.family,
                "prefixLen": prefix_len,
                "scope": nip.scope,
                "temporary": bool(temporary),
                "ifaceKey": iface_key,
                "sourceId": source_id,
                "observedAt": observed_at,
                "provenance": provenance,
            }
        else:
            if prefix_len is not None and existing["prefixLen"] is None:
                existing["prefixLen"] = prefix_len
            if iface_key and not existing["ifaceKey"]:
                existing["ifaceKey"] = iface_key
            if not temporary:
                existing["temporary"] = False

    def add_mac(
        self,
        mac: str,
        *,
        source_id: str,
        observed_at: str,
        provenance: str,
        name: str | None = None,
        operstate: str = "unknown",
        is_wireless: bool | None = None,
        link_speed_mbit: float | None = None,
        rx_bytes: int | None = None,
        tx_bytes: int | None = None,
        rx_bytes_per_sec: float | None = None,
        tx_bytes_per_sec: float | None = None,
        ip: str | None = None,
    ) -> None:
        randomized = is_randomized_mac(mac)
        vendor = lookup_mac_vendor(mac)
        entry = self.macs.get(mac)
        if entry is None:
            entry = {
                "mac": mac,
                "name": name,
                "randomizedMac": randomized,
                "vendor": vendor,
                "operstate": operstate,
                "isVirtual": False,
                "isWireless": is_wireless,
                "linkSpeedMbit": link_speed_mbit,
                "rxBytes": rx_bytes,
                "txBytes": tx_bytes,
                "rxBytesPerSec": rx_bytes_per_sec,
                "txBytesPerSec": tx_bytes_per_sec,
                "addresses": [],
                "sourceId": source_id,
                "observedAt": observed_at,
                "provenance": provenance,
            }
            self.macs[mac] = entry
        else:
            if name and not entry["name"]:
                entry["name"] = name
            if operstate != "unknown":
                entry["operstate"] = operstate
            if is_wireless is not None:
                entry["isWireless"] = is_wireless
            if link_speed_mbit is not None:
                entry["linkSpeedMbit"] = link_speed_mbit
            if rx_bytes is not None:
                entry["rxBytes"] = rx_bytes
            if tx_bytes is not None:
                entry["txBytes"] = tx_bytes
            if rx_bytes_per_sec is not None:
                entry["rxBytesPerSec"] = rx_bytes_per_sec
            if tx_bytes_per_sec is not None:
                entry["txBytesPerSec"] = tx_bytes_per_sec
        if ip and ip not in entry["addresses"]:
            entry["addresses"].append(ip)

    def add_evidence(
        self,
        signal: str,
        strength: str,
        source_id: str,
        observed_at: str,
        detail: str = "",
    ) -> None:
        sig_key = (signal, source_id, detail)
        for existing in self.evidence:
            if (existing["signal"], existing["sourceId"], existing["detail"]) == sig_key:
                return
        self.evidence.append(
            {
                "signal": signal,
                "strength": strength,
                "sourceId": source_id,
                "observedAt": observed_at,
                "detail": sanitize_plain_text(detail),
            }
        )

    def absorb(self, other: "_HostAccumulator") -> None:
        if other is self:
            return
        self.is_local_host = self.is_local_host or other.is_local_host
        self.is_gateway = self.is_gateway or other.is_gateway
        self.is_resolver = self.is_resolver or other.is_resolver
        self.is_proxy_edge = self.is_proxy_edge or other.is_proxy_edge
        for mac, info in other.macs.items():
            if mac not in self.macs:
                self.macs[mac] = info
            else:
                for ip in info["addresses"]:
                    if ip not in self.macs[mac]["addresses"]:
                        self.macs[mac]["addresses"].append(ip)
        for ifname, info in other.local_ifaces.items():
            self.local_ifaces.setdefault(ifname, info)
        for ip, info in other.addresses.items():
            self.addresses.setdefault(ip, info)
        for hn in other.verified_hostnames:
            if hn not in self.verified_hostnames:
                self.verified_hostnames.append(hn)
        for dn in other.local_dns_names:
            if dn not in self.local_dns_names:
                self.local_dns_names.append(dn)
        self.mdns_friendly.extend(other.mdns_friendly)
        for key, alias in other.aliases.items():
            self.aliases.setdefault(key, alias)
        for ev in other.evidence:
            self.add_evidence(
                ev["signal"], ev["strength"], ev["sourceId"], ev["observedAt"], ev["detail"]
            )
        for skey, svc in other.services.items():
            self.services.setdefault(skey, svc)
        self.source_ids |= other.source_ids
        self.provenances |= other.provenances
        if not self.explicit_vendor and other.explicit_vendor:
            self.explicit_vendor = other.explicit_vendor
        self.device_kinds |= other.device_kinds
        if other.first_seen and (not self.first_seen or other.first_seen < self.first_seen):
            self.first_seen = other.first_seen
        if other.last_seen and (not self.last_seen or other.last_seen > self.last_seen):
            self.last_seen = other.last_seen


@dataclass(frozen=True)
class IdentityResolutionResult:
    """Canonical entities produced by one identity-engine pass."""

    hosts: list[dict[str, Any]]
    interfaces: list[dict[str, Any]]
    addresses: list[dict[str, Any]]
    host_by_ip: dict[str, str]
    host_by_mac: dict[str, str]
    host_by_name: dict[str, str]
    local_host_id: str | None
    gateway_host_id: str | None
    conflicts: list[dict[str, Any]]


def _is_generic_hostname(name: str | None) -> bool:
    s = sanitize_plain_text(name).lower().rstrip(".")
    if not s:
        return True
    short = s.split(".", 1)[0]
    return short in GENERIC_HOSTNAMES or is_junk_or_placeholder_name(s)


def _pick_primary_ip(addresses: dict[str, dict[str, Any]]) -> str | None:
    if not addresses:
        return None
    ranked = sorted(
        addresses.values(),
        key=lambda a: (
            0 if a["scope"] == "lan" else (1 if a["scope"] == "overlay" else 2),
            0 if a["family"] == "ipv4" else 1,
            1 if a["temporary"] else 0,
            a["ip"],
        ),
    )
    return ranked[0]["ip"]


def _pick_primary_mac(macs: dict[str, dict[str, Any]]) -> str | None:
    if not macs:
        return None
    ranked = sorted(
        macs.values(),
        key=lambda m: (
            0 if not m["randomizedMac"] else 1,
            0 if m["operstate"] == "up" else 1,
            0 if m["addresses"] else 1,
            m["mac"],
        ),
    )
    return ranked[0]["mac"]


def _infer_role(acc: _HostAccumulator, randomized: bool, vendor: str | None) -> str:
    if acc.is_gateway or acc.is_resolver or acc.is_proxy_edge:
        return "infra"
    for dk in acc.device_kinds:
        low = dk.lower()
        if any(k in low for k in ("gateway", "router", "switch", "access point", "ap")):
            return "infra"
    service_types = {str(s.get("serviceType") or "").lower() for s in acc.services.values()}
    if acc.is_local_host:
        return "workstation"
    if "_home-assistant._tcp" in service_types:
        return "server"
    if service_types & _IOT_SERVICES:
        return "iot"
    if service_types & _PERSONAL_SERVICES:
        return "personal"
    if service_types & _SERVER_SERVICES:
        return "server"
    if "_workstation._tcp" in service_types:
        return "workstation"
    if vendor in IOT_VENDORS:
        return "iot"
    if randomized:
        return "personal"
    if acc.local_dns_names or acc.verified_hostnames:
        return "server"
    return "personal"


def resolve_identities(
    batches: Iterable[ObservationBatch],
    *,
    user_aliases: dict[str, str] | None = None,
    extra_evidence: dict[str, list[dict[str, Any]]] | None = None,
    now_iso: str | None = None,
) -> IdentityResolutionResult:
    """Resolve observation batches into canonical Host, Interface, and Address lists.

    Parameters
    ----------
    batches:
        Read-only ObservationBatch objects emitted by registered providers.
    user_aliases:
        Optional user-supplied display name overrides keyed by ``mac:<mac>``,
        ``ip:<ip>``, or ``host:<id>``.
    extra_evidence:
        Optional supplemental evidence lists keyed by canonical IP or MAC (for
        instance, an on-demand ping timeout or TCP reachability check).
    """
    now = now_iso or utc_now_iso()
    aliases_map = {str(k).lower(): str(v) for k, v in (user_aliases or {}).items()}
    batch_list = list(batches)

    accumulators: list[_HostAccumulator] = []
    by_mac: dict[str, _HostAccumulator] = {}
    by_ip: dict[str, _HostAccumulator] = {}
    local_acc: _HostAccumulator | None = None
    conflicts: list[dict[str, Any]] = []
    conflict_ips: set[str] = set()

    def _new_acc(key: str, ts: str) -> _HostAccumulator:
        acc = _HostAccumulator(key, ts or now)
        accumulators.append(acc)
        return acc

    def _merge_acc(target: _HostAccumulator, source: _HostAccumulator) -> _HostAccumulator:
        nonlocal local_acc
        if target is source:
            return target
        if source.is_local_host and not target.is_local_host:
            target, source = source, target
        target.absorb(source)
        for mac, holder in list(by_mac.items()):
            if holder is source:
                by_mac[mac] = target
        for ip, holder in list(by_ip.items()):
            if holder is source:
                by_ip[ip] = target
        if local_acc is source:
            local_acc = target
        if source in accumulators:
            accumulators.remove(source)
        return target

    # Gather observations by type from non-disabled batches.
    iface_obs: list[InterfaceObservation] = []
    neigh_obs: list[NeighborObservation] = []
    client_obs: list[ClientObservation] = []
    mdns_obs: list[MdnsObservation] = []
    lease_obs: list[DhcpLeaseObservation] = []
    dns_obs: list[DnsRecordObservation] = []
    resolver_obs: list[ResolverStatusObservation] = []
    route_obs: list[ProxyRouteObservation] = []

    for batch in batch_list:
        if batch.status == "disabled":
            continue
        for obs in batch.observations:
            if isinstance(obs, InterfaceObservation):
                iface_obs.append(obs)
            elif isinstance(obs, NeighborObservation):
                neigh_obs.append(obs)
            elif isinstance(obs, ClientObservation):
                client_obs.append(obs)
            elif isinstance(obs, MdnsObservation):
                mdns_obs.append(obs)
            elif isinstance(obs, DhcpLeaseObservation):
                lease_obs.append(obs)
            elif isinstance(obs, DnsRecordObservation):
                dns_obs.append(obs)
            elif isinstance(obs, ResolverStatusObservation):
                resolver_obs.append(obs)
            elif isinstance(obs, ProxyRouteObservation):
                route_obs.append(obs)

    # 1. Local host interfaces first (unifies all physical NICs on this machine)
    for obs in iface_obs:
        if obs.is_virtual or is_virtual_interface(obs.name):
            continue
        if obs.is_local_host:
            if local_acc is None:
                local_acc = _new_acc(f"local:{obs.host_name or 'localhost'}", obs.observed_at)
                local_acc.is_local_host = True
            acc = local_acc
        else:
            mac = normalize_mac(obs.mac)
            acc = by_mac.get(mac) if mac else None
            if acc is None:
                acc = _new_acc(f"iface:{mac or obs.host_name or obs.name}", obs.observed_at)
        acc.touch(obs.observed_at, obs.source_id, obs.provenance)
        clean_host = sanitize_plain_text(obs.host_name)
        if clean_host and not is_junk_or_placeholder_name(clean_host):
            if clean_host not in acc.verified_hostnames:
                acc.verified_hostnames.append(clean_host)
            acc.add_alias(clean_host, "hostname", obs.source_id)
        if obs.is_local_host:
            acc.add_evidence(
                "local_host",
                "strong",
                obs.source_id,
                obs.observed_at,
                f"local interface {obs.name}",
            )
        mac = normalize_mac(obs.mac)
        valid_addrs: list[str] = []
        for addr_entry in obs.addresses:
            nip = normalize_ip(addr_entry.get("ip"))
            if nip is None or not nip.is_lan_eligible:
                continue
            acc.add_address(
                nip,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                prefix_len=addr_entry.get("prefixLen"),
                temporary=bool(addr_entry.get("temporary")),
                iface_key=mac or obs.name,
            )
            by_ip[nip.ip] = acc
            valid_addrs.append(nip.ip)
        if mac:
            acc.add_mac(
                mac,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                name=obs.name,
                operstate=obs.operstate,
                is_wireless=obs.is_wireless,
                link_speed_mbit=obs.link_speed_mbit,
                rx_bytes=obs.rx_bytes,
                tx_bytes=obs.tx_bytes,
                rx_bytes_per_sec=obs.rx_bytes_per_sec,
                tx_bytes_per_sec=obs.tx_bytes_per_sec,
            )
            for ip in valid_addrs:
                if ip not in acc.macs[mac]["addresses"]:
                    acc.macs[mac]["addresses"].append(ip)
            by_mac[mac] = acc
        else:
            acc.local_ifaces[obs.name] = {
                "name": obs.name,
                "mac": None,
                "randomizedMac": False,
                "vendor": None,
                "operstate": obs.operstate,
                "isVirtual": False,
                "isWireless": obs.is_wireless,
                "linkSpeedMbit": obs.link_speed_mbit,
                "rxBytes": obs.rx_bytes,
                "txBytes": obs.tx_bytes,
                "rxBytesPerSec": obs.rx_bytes_per_sec,
                "txBytesPerSec": obs.tx_bytes_per_sec,
                "addresses": valid_addrs,
                "sourceId": obs.source_id,
                "observedAt": obs.observed_at,
                "provenance": obs.provenance,
            }

    # 2. L2/L3 neighbors
    for obs in neigh_obs:
        if is_virtual_interface(obs.interface):
            continue
        nip = normalize_ip(obs.ip)
        if nip is None or not nip.is_lan_eligible:
            continue
        mac = normalize_mac(obs.mac)
        states = tuple(str(s).upper() for s in (obs.states or ()))
        state_set = set(states)
        is_unresolved_only = (not mac) and bool(state_set <= {"FAILED", "INCOMPLETE"} or not state_set)

        existing_by_ip = by_ip.get(nip.ip)
        existing_by_mac = by_mac.get(mac) if mac else None

        if is_unresolved_only:
            # Attach passive FAILED/INCOMPLETE evidence only to an existing host;
            # never fabricate a ghost host for a failed probe on an empty IP.
            if existing_by_ip is not None:
                sig = "neighbor_failed_once" if "FAILED" in state_set else "neighbor_incomplete"
                existing_by_ip.add_evidence(
                    sig,
                    "weak",
                    obs.source_id,
                    obs.observed_at,
                    f"neighbor {','.join(states) or 'INCOMPLETE'} on {obs.interface}",
                )
            continue

        # Detect concurrent IP conflict across two distinct MACs
        if (
            mac
            and existing_by_ip is not None
            and existing_by_ip.macs
            and mac not in existing_by_ip.macs
            and existing_by_mac is not existing_by_ip
        ):
            # Do NOT merge two different MACs claiming the same IP!
            conflict_ips.add(nip.ip)
            other_macs = sorted(existing_by_ip.macs.keys())
            conflicts.append(
                {
                    "kind": "ip_conflict",
                    "ip": nip.ip,
                    "macs": sorted({mac, *other_macs}),
                    "sourceId": obs.source_id,
                    "observedAt": obs.observed_at,
                    "provenance": "derived",
                }
            )
            acc = existing_by_mac or _new_acc(f"mac:{mac}", obs.observed_at)
        elif existing_by_mac is not None and existing_by_ip is not None and existing_by_mac is not existing_by_ip:
            # Same MAC already known; if IP holder had no conflicting MAC, unify!
            if not existing_by_ip.macs:
                acc = _merge_acc(existing_by_mac, existing_by_ip)
            else:
                acc = existing_by_mac
        else:
            acc = existing_by_mac or existing_by_ip or _new_acc(
                f"mac:{mac}" if mac else f"ip:{nip.ip}", obs.observed_at
            )

        acc.touch(obs.observed_at, obs.source_id, obs.provenance)
        if obs.is_gateway:
            acc.is_gateway = True
        acc.add_address(
            nip,
            source_id=obs.source_id,
            observed_at=obs.observed_at,
            provenance=obs.provenance,
            iface_key=mac,
        )
        if nip.ip not in conflict_ips:
            by_ip[nip.ip] = acc
        if mac:
            acc.add_mac(
                mac,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                ip=nip.ip,
            )
            by_mac[mac] = acc
        if obs.hostname:
            fqdn = normalize_fqdn(obs.hostname)
            if fqdn and not is_junk_or_placeholder_name(fqdn):
                if fqdn not in acc.local_dns_names:
                    acc.local_dns_names.append(fqdn)
                acc.add_alias(fqdn, "ptr", obs.source_id, demoted=False)
            elif obs.hostname:
                acc.add_alias(obs.hostname, "ptr", obs.source_id, demoted=True)

        # Weighted presence evidence from neighbor state array
        if "REACHABLE" in state_set:
            acc.add_evidence(
                "neighbor_reachable",
                "strong",
                obs.source_id,
                obs.observed_at,
                f"neighbor REACHABLE on {obs.interface}",
            )
        elif state_set & {"STALE", "DELAY", "PROBE"}:
            sig = "neighbor_stale" if "STALE" in state_set else (
                "neighbor_delay" if "DELAY" in state_set else "neighbor_probe"
            )
            acc.add_evidence(
                sig,
                "medium",
                obs.source_id,
                obs.observed_at,
                f"neighbor {','.join(states)} on {obs.interface}",
            )
        elif state_set & {"PERMANENT", "NOARP"}:
            acc.add_evidence(
                "neighbor_permanent",
                "medium",
                obs.source_id,
                obs.observed_at,
                f"neighbor {','.join(states)} on {obs.interface}",
            )
        elif "FAILED" in state_set:
            acc.add_evidence(
                "neighbor_failed_once",
                "weak",
                obs.source_id,
                obs.observed_at,
                f"neighbor FAILED on {obs.interface}",
            )

    # 3. Controller / network client observations (e.g. UniFi, Pi-hole network devices, Tailscale)
    for obs in client_obs:
        nip = normalize_ip(obs.ip) if obs.ip else None
        if nip is not None and not nip.is_lan_eligible:
            nip = None
        mac = normalize_mac(obs.mac) if obs.mac else None
        if nip is None and mac is None:
            continue

        existing_by_mac = by_mac.get(mac) if mac else None
        existing_by_ip = by_ip.get(nip.ip) if nip else None
        if existing_by_mac is not None:
            acc = existing_by_mac
            if existing_by_ip is not None and existing_by_ip is not acc and not existing_by_ip.macs:
                acc = _merge_acc(acc, existing_by_ip)
        elif existing_by_ip is not None and (not mac or not existing_by_ip.macs or mac in existing_by_ip.macs):
            acc = existing_by_ip
        else:
            acc = _new_acc(f"mac:{mac}" if mac else f"ip:{nip.ip}", obs.observed_at)

        acc.touch(obs.observed_at, obs.source_id, obs.provenance)
        if obs.is_gateway:
            acc.is_gateway = True
        if obs.device_kind:
            acc.device_kinds.add(sanitize_plain_text(obs.device_kind))
        if obs.vendor and not (mac and is_randomized_mac(mac)):
            acc.explicit_vendor = sanitize_plain_text(obs.vendor)
        if nip is not None:
            acc.add_address(
                nip,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                iface_key=mac,
            )
            if nip.ip not in conflict_ips:
                by_ip[nip.ip] = acc
        if mac:
            acc.add_mac(
                mac,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                ip=nip.ip if nip else None,
            )
            by_mac[mac] = acc
        for cand_name, akind in ((obs.name, "client_name"), (obs.hostname, "hostname")):
            if not cand_name:
                continue
            clean = sanitize_plain_text(cand_name)
            if clean and not is_junk_or_placeholder_name(clean):
                if clean not in acc.verified_hostnames:
                    acc.verified_hostnames.append(clean)
                acc.add_alias(clean, akind, obs.source_id, demoted=False)
            elif clean:
                acc.add_alias(clean, akind, obs.source_id, demoted=True)
        if obs.connected is True:
            acc.add_evidence(
                "unifi_connected",
                "strong",
                obs.source_id,
                obs.observed_at,
                "controller reports client connected",
            )
        elif obs.last_query:
            acc.add_evidence(
                "recent_query",
                "medium",
                obs.source_id,
                obs.observed_at,
                f"recent DNS query ({obs.last_query})",
            )

    # 4. DHCP leases
    for obs in lease_obs:
        nip = normalize_ip(obs.ip)
        if nip is None or not nip.is_lan_eligible:
            continue
        mac = normalize_mac(obs.mac) if obs.mac else None
        existing_by_mac = by_mac.get(mac) if mac else None
        existing_by_ip = by_ip.get(nip.ip)
        if existing_by_mac is not None:
            acc = existing_by_mac
        elif existing_by_ip is not None and (not mac or not existing_by_ip.macs or mac in existing_by_ip.macs):
            acc = existing_by_ip
        else:
            acc = _new_acc(f"mac:{mac}" if mac else f"ip:{nip.ip}", obs.observed_at)
        acc.touch(obs.observed_at, obs.source_id, obs.provenance)
        acc.add_address(
            nip,
            source_id=obs.source_id,
            observed_at=obs.observed_at,
            provenance=obs.provenance,
            iface_key=mac,
        )
        if nip.ip not in conflict_ips:
            by_ip[nip.ip] = acc
        if mac:
            acc.add_mac(
                mac,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                ip=nip.ip,
            )
            by_mac[mac] = acc
        if obs.hostname:
            clean = sanitize_plain_text(obs.hostname)
            if clean and not is_junk_or_placeholder_name(clean):
                if clean not in acc.verified_hostnames:
                    acc.verified_hostnames.append(clean)
                acc.add_alias(clean, "dhcp_hostname", obs.source_id, demoted=False)
            elif clean:
                acc.add_alias(clean, "dhcp_hostname", obs.source_id, demoted=True)
        if not obs.is_static:
            acc.add_evidence(
                "dhcp_active_lease",
                "medium",
                obs.source_id,
                obs.observed_at,
                f"active DHCP lease ({obs.source_id})",
            )
        else:
            acc.add_evidence(
                "static_lease_only",
                "weak",
                obs.source_id,
                obs.observed_at,
                f"static DHCP reservation ({obs.source_id})",
            )

    # 5. mDNS / DNS-SD observations (demote 32-hex UUIDs, extract friendly names & MACs)
    for obs in mdns_obs:
        if is_virtual_interface(obs.interface):
            continue
        valid_nips = [
            nip
            for raw_addr in obs.addresses
            if (nip := normalize_ip(raw_addr)) is not None and nip.is_lan_eligible
        ]
        if not valid_nips:
            continue
        mac = extract_mac_from_mdns(obs)

        # Find matching host by MAC or any address on this observation
        acc: _HostAccumulator | None = by_mac.get(mac) if mac else None
        if acc is None:
            for nip in valid_nips:
                hit = by_ip.get(nip.ip)
                if hit is not None:
                    # Only attach if MAC doesn't conflict with an existing distinct MAC
                    if mac and hit.macs and mac not in hit.macs:
                        continue
                    acc = hit
                    break
        if acc is None:
            acc = _new_acc(
                f"mac:{mac}" if mac else f"ip:{valid_nips[0].ip}",
                obs.observed_at,
            )

        acc.touch(obs.observed_at, obs.source_id, obs.provenance)
        for nip in valid_nips:
            acc.add_address(
                nip,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                iface_key=mac,
            )
            if nip.ip not in conflict_ips:
                by_ip[nip.ip] = acc
        if mac:
            acc.add_mac(
                mac,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
            )
            for nip in valid_nips:
                if nip.ip not in acc.macs[mac]["addresses"]:
                    acc.macs[mac]["addresses"].append(nip.ip)
            by_mac[mac] = acc

        # Host target (.local) — demote HA 32-hex UUIDs & hex/serial blobs to technical aliases
        if obs.host_target:
            norm_target = normalize_fqdn(obs.host_target)
            if norm_target:
                is_junk = (
                    is_ha_uuid_hostname(norm_target)
                    or is_junk_or_placeholder_name(obs.host_target)
                    or is_junk_or_placeholder_name(norm_target)
                )
                acc.add_alias(norm_target, "mdns_host", obs.source_id, demoted=is_junk)
                if not is_junk and obs.service_type.lower() in ("_workstation._tcp", "_ssh._tcp"):
                    short = short_dns_label(norm_target)
                    if short and not _is_generic_hostname(short) and short not in acc.verified_hostnames:
                        acc.verified_hostnames.append(short)

        # Friendly name from service instance / TXT
        friendly, rank = extract_mdns_friendly_name(obs)
        if friendly:
            acc.mdns_friendly.append((friendly, rank))
            acc.add_alias(friendly, "mdns_friendly", obs.source_id, demoted=False)
        elif obs.instance_name:
            acc.add_alias(obs.instance_name, "mdns_instance", obs.source_id, demoted=True)

        # Record service metadata (skip pure noise pairing services from service list)
        stype = obs.service_type.lower()
        if stype not in _NOISE_MDNS_SERVICES:
            skey = (stype, friendly or sanitize_plain_text(obs.instance_name), obs.port)
            acc.services[skey] = {
                "name": friendly or sanitize_plain_text(obs.instance_name),
                "serviceType": stype,
                "port": obs.port,
                "ingress": "mdns",
                "sourceId": obs.source_id,
                "observedAt": obs.observed_at,
                "provenance": obs.provenance,
            }

        acc.add_evidence(
            "mdns_resolved",
            "medium",
            obs.source_id,
            obs.observed_at,
            f"mDNS {obs.service_type} resolved",
        )

    # 6. Multi-homed conservative consolidation:
    # Unify two non-randomized hosts ONLY when they share a corroborated
    # non-generic verified hostname (e.g. Raspberry Pi 'aka' with eth0+wlan0
    # both advertising _workstation._tcp for aka.local with same vendor OUI).
    # NEVER merge randomized MACs here!
    workstation_by_name: dict[str, _HostAccumulator] = {}
    for acc in list(accumulators):
        if acc not in accumulators:
            continue
        if not acc.macs or any(m["randomizedMac"] for m in acc.macs.values()):
            continue
        ws_names = [
            short_dns_label(alias["value"])
            for alias in acc.aliases.values()
            if alias["kind"] == "mdns_host" and not alias["demoted"]
        ]
        has_ws_svc = any(
            str(s.get("serviceType") or "").lower() in ("_workstation._tcp", "_ssh._tcp")
            for s in acc.services.values()
        )
        if not has_ws_svc or not ws_names:
            continue
        anchor_name = ws_names[0]
        if _is_generic_hostname(anchor_name):
            continue
        other = workstation_by_name.get(anchor_name)
        if other is None:
            workstation_by_name[anchor_name] = acc
            continue
        # Corroborate: same vendor OUI (e.g. Raspberry Pi eth0+wlan0)
        v_a = {m["vendor"] for m in acc.macs.values() if m["vendor"]}
        v_b = {m["vendor"] for m in other.macs.values() if m["vendor"]}
        if v_a and v_b and (v_a & v_b):
            _merge_acc(other, acc)

    # 7. Attach local DNS A/AAAA/PTR names and resolver/proxy-edge badges
    resolver_ips: set[str] = set()
    resolver_names: set[str] = set()
    for robs in resolver_obs:
        nip = normalize_ip(robs.address)
        if nip and nip.is_lan_eligible:
            resolver_ips.add(nip.ip)
        if robs.name:
            rshort = short_dns_label(robs.name)
            if rshort and not _is_generic_hostname(rshort):
                resolver_names.add(rshort)

    proxy_edge_ips: set[str] = set()
    for pobs in route_obs:
        if pobs.proxy_host_ip:
            nip = normalize_ip(pobs.proxy_host_ip)
            if nip and nip.is_lan_eligible:
                proxy_edge_ips.add(nip.ip)

    for ip in resolver_ips:
        if ip in by_ip:
            by_ip[ip].is_resolver = True
    if resolver_names:
        for acc in accumulators:
            if acc.is_resolver:
                continue
            cand_names = {
                short_dns_label(n)
                for n in (*acc.verified_hostnames, *acc.local_dns_names)
                if n
            }
            if cand_names & resolver_names:
                acc.is_resolver = True
    for ip in proxy_edge_ips:
        if ip in by_ip:
            by_ip[ip].is_proxy_edge = True

    for dobs in dns_obs:
        if not dobs.enabled:
            continue
        rtype = dobs.record_type.upper()
        owner = normalize_fqdn(dobs.owner)
        if not owner or owner.startswith("*."):
            continue
        if rtype in ("A", "AAAA"):
            nip = normalize_ip(dobs.value)
            if nip and nip.ip in by_ip:
                acc = by_ip[nip.ip]
                if not is_junk_or_placeholder_name(owner):
                    if owner not in acc.local_dns_names:
                        acc.local_dns_names.append(owner)
                    acc.add_alias(owner, "dns_record", dobs.source_id, demoted=False)

    # 8. Attach supplemental evidence (e.g., on-demand ping/TCP probe results)
    if extra_evidence:
        for key, ev_list in extra_evidence.items():
            clean_key = str(key).strip().lower()
            target_acc = by_ip.get(clean_key) or by_mac.get(clean_key)
            if target_acc is None:
                continue
            for ev in ev_list:
                target_acc.add_evidence(
                    str(ev.get("signal") or ""),
                    str(ev.get("strength") or "weak"),
                    str(ev.get("sourceId") or "local:probe"),
                    str(ev.get("observedAt") or now),
                    str(ev.get("detail") or ""),
                )

    # 9. Finalize canonical Host, Interface, and Address lists
    hosts: list[dict[str, Any]] = []
    interfaces: list[dict[str, Any]] = []
    addresses: list[dict[str, Any]] = []
    host_by_ip: dict[str, str] = {}
    host_by_mac: dict[str, str] = {}
    host_by_name: dict[str, str] = {}
    local_host_id: str | None = None
    gateway_host_id: str | None = None

    for acc in accumulators:
        primary_ip = _pick_primary_ip(acc.addresses)
        primary_mac = _pick_primary_mac(acc.macs)
        if not primary_ip and not primary_mac and not acc.is_local_host:
            continue

        # Deterministic canonical host ID
        if acc.is_local_host:
            host_anchor = f"local:{acc.verified_hostnames[0].lower() if acc.verified_hostnames else 'self'}"
        elif primary_mac and not is_randomized_mac(primary_mac):
            host_anchor = f"mac:{primary_mac}"
        elif primary_mac:
            host_anchor = f"rmac:{primary_mac}"
        else:
            host_anchor = f"ip:{primary_ip}"
        host_id = _stable_id("host", host_anchor)

        all_macs = list(acc.macs.values())
        randomized = bool(all_macs) and all(m["randomizedMac"] for m in all_macs)
        vendor: str | None = None
        if not randomized:
            vendor = next((m["vendor"] for m in all_macs if m["vendor"]), None) or acc.explicit_vendor

        # Resolve user alias override (host_id > any mac > any ip)
        user_alias = aliases_map.get(host_id.lower())
        if not user_alias:
            for mac in sorted(acc.macs):
                if f"mac:{mac}" in aliases_map:
                    user_alias = aliases_map[f"mac:{mac}"]
                    break
        if not user_alias:
            for ip in sorted(acc.addresses):
                if f"ip:{ip}" in aliases_map:
                    user_alias = aliases_map[f"ip:{ip}"]
                    break

        display_name, name_source = select_display_name(
            user_alias=user_alias,
            verified_hostnames=acc.verified_hostnames,
            local_dns_names=acc.local_dns_names,
            mdns_friendly_names=acc.mdns_friendly,
            vendor=vendor,
            randomized_mac=randomized,
            primary_ip=primary_ip,
            primary_mac=primary_mac,
        )

        presence = evaluate_presence(acc.evidence)
        role = _infer_role(acc, randomized, vendor)

        # Build canonical Interface objects for this host
        iface_ids: list[str] = []
        iface_id_by_key: dict[str, str] = {}
        for mac in sorted(acc.macs):
            minfo = acc.macs[mac]
            iid = f"if:{mac}"
            iface_ids.append(iid)
            iface_id_by_key[mac] = iid
            if minfo.get("name"):
                iface_id_by_key[str(minfo["name"])] = iid
            interfaces.append(
                {
                    "id": iid,
                    "hostId": host_id,
                    "name": minfo["name"],
                    "mac": mac,
                    "randomizedMac": bool(minfo["randomizedMac"]),
                    "vendor": None if minfo["randomizedMac"] else minfo["vendor"],
                    "operstate": minfo["operstate"],
                    "isVirtual": False,
                    "isWireless": minfo["isWireless"],
                    "linkSpeedMbit": minfo["linkSpeedMbit"],
                    "rxBytes": minfo["rxBytes"],
                    "txBytes": minfo["txBytes"],
                    "rxBytesPerSec": minfo["rxBytesPerSec"],
                    "txBytesPerSec": minfo["txBytesPerSec"],
                    "addresses": sorted(set(minfo["addresses"])),
                    "sourceId": minfo["sourceId"],
                    "observedAt": minfo["observedAt"],
                    "provenance": minfo["provenance"],
                }
            )
            host_by_mac[mac] = host_id

        for ifname, info in sorted(acc.local_ifaces.items()):
            iid = f"if:{host_id}:{ifname}"
            iface_ids.append(iid)
            iface_id_by_key[ifname] = iid
            interfaces.append(
                {
                    "id": iid,
                    "hostId": host_id,
                    "name": ifname,
                    "mac": None,
                    "randomizedMac": False,
                    "vendor": None,
                    "operstate": info["operstate"],
                    "isVirtual": False,
                    "isWireless": info["isWireless"],
                    "linkSpeedMbit": info["linkSpeedMbit"],
                    "rxBytes": info["rxBytes"],
                    "txBytes": info["txBytes"],
                    "rxBytesPerSec": info["rxBytesPerSec"],
                    "txBytesPerSec": info["txBytesPerSec"],
                    "addresses": sorted(set(info["addresses"])),
                    "sourceId": info["sourceId"],
                    "observedAt": info["observedAt"],
                    "provenance": info["provenance"],
                }
            )

        # Build canonical Address objects for this host
        addr_ids: list[str] = []
        for ip in sorted(acc.addresses):
            ainfo = acc.addresses[ip]
            aid = f"addr:{host_id}:{ip}" if ip in conflict_ips else f"addr:{ip}"
            addr_ids.append(aid)
            addresses.append(
                {
                    "id": aid,
                    "hostId": host_id,
                    "interfaceId": iface_id_by_key.get(str(ainfo.get("ifaceKey") or "")),
                    "ip": ip,
                    "family": ainfo["family"],
                    "prefixLen": ainfo["prefixLen"],
                    "scope": ainfo["scope"],
                    "temporary": bool(ainfo["temporary"]),
                    "sourceId": ainfo["sourceId"],
                    "observedAt": ainfo["observedAt"],
                    "provenance": ainfo["provenance"],
                }
            )
            if ip not in conflict_ips:
                host_by_ip[ip] = host_id

        badges: list[str] = []
        if acc.is_gateway:
            badges.append("gateway")
            gateway_host_id = host_id
        if acc.is_local_host:
            badges.append("local-host")
            local_host_id = host_id
        if acc.is_resolver:
            badges.append("resolver")
        if acc.is_proxy_edge:
            badges.append("proxy-edge")
        if randomized:
            badges.append("randomized-mac")
        if len(iface_ids) > 1:
            badges.append("multi-homed")
        if role == "iot":
            badges.append("iot")
        if any(a["scope"] == "overlay" for a in acc.addresses.values()):
            badges.append("overlay")

        dns_names = sorted(
            {
                *(n for n in acc.local_dns_names if not is_junk_or_placeholder_name(n)),
                *(
                    a["value"]
                    for a in acc.aliases.values()
                    if a["kind"] in ("dns_record", "ptr", "mdns_host") and not a["demoted"]
                ),
            }
        )
        for name in dns_names:
            host_by_name[name.lower()] = host_id
            short = short_dns_label(name)
            if short and short not in host_by_name:
                host_by_name[short] = host_id
        host_by_name.setdefault(display_name.lower(), host_id)

        provenance = (
            "observed"
            if "observed" in acc.provenances
            else ("configured" if "configured" in acc.provenances else "derived")
        )

        hosts.append(
            {
                "id": host_id,
                "displayName": display_name,
                "displayNameSource": name_source,
                "aliases": sorted(
                    acc.aliases.values(),
                    key=lambda a: (bool(a["demoted"]), a["kind"], a["value"].lower()),
                ),
                "role": role,
                "isLocalHost": acc.is_local_host,
                "isGateway": acc.is_gateway,
                "presence": presence,
                "presenceEvidence": acc.evidence,
                "primaryIp": primary_ip,
                "primaryMac": primary_mac,
                "randomizedMac": randomized,
                "vendor": vendor,
                "interfaceIds": iface_ids,
                "addressIds": addr_ids,
                "dnsNames": dns_names,
                "services": sorted(
                    acc.services.values(),
                    key=lambda s: (str(s.get("name") or "").lower(), str(s.get("serviceType") or "")),
                ),
                "badges": badges,
                "mergeSuggestions": [],
                "firstSeen": acc.first_seen,
                "lastSeen": acc.last_seen,
                "sourceIds": sorted(acc.source_ids),
                "provenance": provenance,
            }
        )

    # 10. Conservative merge suggestions for randomized-MAC hosts:
    # NEVER merge or suggest merging two concurrently online randomized MACs!
    _attach_conservative_merge_suggestions(hosts)

    # Deterministic display ordering: gateway -> infra -> server -> workstation -> personal -> iot
    role_order = {"infra": 0, "server": 1, "workstation": 2, "personal": 3, "iot": 4}
    hosts.sort(
        key=lambda h: (
            0 if h["isGateway"] else 1,
            role_order.get(h["role"], 9),
            h["displayName"].lower(),
            h["id"],
        )
    )
    interfaces.sort(key=lambda i: (i["hostId"], i["id"]))
    addresses.sort(key=lambda a: (a["hostId"], a["ip"]))

    return IdentityResolutionResult(
        hosts=hosts,
        interfaces=interfaces,
        addresses=addresses,
        host_by_ip=host_by_ip,
        host_by_mac=host_by_mac,
        host_by_name=host_by_name,
        local_host_id=local_host_id,
        gateway_host_id=gateway_host_id,
        conflicts=conflicts,
    )


def _attach_conservative_merge_suggestions(hosts: list[dict[str, Any]]) -> None:
    """Suggest conservative merges for rotated randomized-MAC hosts.

    Strict invariant: NEVER suggest merging two hosts that are both currently
    ``online`` (concurrently online distinct MACs are two distinct devices or
    active interfaces, never a rotated single device).
    """
    by_display: dict[str, list[dict[str, Any]]] = {}
    for host in hosts:
        if not host["randomizedMac"]:
            continue
        key = host["displayName"].strip().lower()
        if not key or _is_generic_hostname(key) or normalize_ip(key) or normalize_mac(key):
            continue
        by_display.setdefault(key, []).append(host)

    for _name, group in by_display.items():
        if len(group) < 2:
            continue
        for i, a in enumerate(group):
            for b in group[i + 1 :]:
                if a["presence"] == "online" and b["presence"] == "online":
                    # Concurrently online MACs are NEVER merged or suggested!
                    continue
                suggestion_a = {
                    "candidateHostId": b["id"],
                    "reason": f"Shared name '{a['displayName']}' with non-concurrent randomized MAC",
                    "confidence": "medium",
                }
                suggestion_b = {
                    "candidateHostId": a["id"],
                    "reason": f"Shared name '{b['displayName']}' with non-concurrent randomized MAC",
                    "confidence": "medium",
                }
                a["mergeSuggestions"].append(suggestion_a)
                b["mergeSuggestions"].append(suggestion_b)
