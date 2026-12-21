"""Canonical Host, Interface, and Address identity engine for Lanarchy 1.0.

Replaces fragmented presentation buckets with a single evidence-driven canonical
model:
  - Normalizes FQDNs, IPv4/IPv6 addresses (via stdlib ipaddress), and MACs.
  - Detects locally-administered / randomized MACs (second hex digit in
    {'2','6','a','e'}), never guesses vendor from them, and never merges two
    concurrently online MACs.
  - Centralizes IP-conflict detection across all observation sources
    (interfaces, neighbors, controller clients, DHCP leases, and mDNS), leaving
    ambiguous IP ownership unresolved and emitting host-scoped address IDs.
  - Partitions grouped mDNS advertisements by established address ownership so
    randomized-MAC hosts stay isolated.
  - Anchors canonical host IDs to NIC-state-independent permanent identifiers.
  - Demotes junk/placeholder names (including Home Assistant 32-hex .local
    UUIDs, hex/UUID blobs, ISP PTRs, UNIX?, unknown device, '—') to technical
    aliases and extracts sanitized mDNS friendly names with full \\DDD unescaping.
  - Excludes virtual/container interfaces and link-local/multicast/loopback
    addresses from physical LAN host inventory.
  - Implements an honest, freshness-aware presence model (plus downgrade
    hysteresis helper) where ICMP timeout, stale batches, and neighbor STALE
    never falsely mark a host offline or online.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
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

# Exact device-kind role classification (token / phrase exact matching, never substrings!)
_INFRA_KIND_PHRASES: frozenset[str] = frozenset(
    {
        "gateway",
        "router",
        "switch",
        "access point",
        "wireless access point",
        "wifi ap",
        "unifi ap",
        "firewall",
        "modem",
        "network switch",
        "managed switch",
    }
)
_INFRA_KIND_TOKENS: frozenset[str] = frozenset(
    {"gateway", "router", "switch", "ap", "wap", "firewall", "modem"}
)
_WORKSTATION_KIND_TOKENS: frozenset[str] = frozenset(
    {"laptop", "desktop", "workstation", "notebook", "macbook", "imac", "pc"}
)
_PERSONAL_KIND_TOKENS: frozenset[str] = frozenset(
    {"phone", "iphone", "smartphone", "tablet", "ipad", "watch", "wearable", "handheld"}
)
_IOT_KIND_TOKENS: frozenset[str] = frozenset(
    {"iot", "tv", "speaker", "printer", "scanner", "camera", "thermostat", "sensor", "bulb", "plug"}
)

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
_WORD_TOKENS_RE = re.compile(r"[a-z0-9]+")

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

_FRIENDLY_SERVICE_LABELS: dict[str, str] = {
    "_ssh._tcp": "SSH",
    "_sftp-ssh._tcp": "SFTP",
    "_http._tcp": "HTTP",
    "_https._tcp": "HTTPS",
    "_smb._tcp": "SMB",
    "_nfs._tcp": "NFS",
    "_home-assistant._tcp": "Home Assistant",
    "_esphomelib._tcp": "ESPHome",
    "_sonos._tcp": "Sonos",
    "_ipp._tcp": "Printer",
    "_ipps._tcp": "Printer",
    "_printer._tcp": "Printer",
    "_uscans._tcp": "Scanner",
    "_uscan._tcp": "Scanner",
    "_workstation._tcp": "Workstation",
    "_companion-link._tcp": "Companion Link",
    "_airplay._tcp": "AirPlay",
    "_raop._tcp": "AirPlay Audio",
    "_androidtvremote2._tcp": "Android TV",
    "_googlecast._tcp": "Google Cast",
    "_spotify-connect._tcp": "Spotify Connect",
}

# Maximum distance between the lower 3 octets of two same-OUI NICs to treat
# them as corroborated dual-NIC hardware on the same physical machine (e.g.
# Raspberry Pi eth0/wlan0 differ by 1; multi-port NICs differ by 1..4).
MAX_ADJACENT_NIC_DISTANCE = 16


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


def _are_adjacent_same_oui_macs(mac_a: str, mac_b: str) -> bool:
    """True when two non-randomized MACs share the exact 3-octet OUI and have adjacent NIC IDs."""
    if not mac_a or not mac_b or mac_a == mac_b:
        return False
    if is_randomized_mac(mac_a) or is_randomized_mac(mac_b):
        return False
    if mac_a[:8] != mac_b[:8]:
        return False
    nic_a = int(mac_a[9:].replace(":", ""), 16)
    nic_b = int(mac_b[9:].replace(":", ""), 16)
    return 0 < abs(nic_a - nic_b) <= MAX_ADJACENT_NIC_DISTANCE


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


def clean_service_display_name(candidate: str | None, service_type: str) -> str:
    """Return a clean, placeholder-free display name for a discovered service."""
    cand = sanitize_plain_text(candidate)
    if cand and not is_junk_or_placeholder_name(cand):
        return cand
    stype = sanitize_plain_text(service_type).lower()
    if stype in _FRIENDLY_SERVICE_LABELS:
        return _FRIENDLY_SERVICE_LABELS[stype]
    # Derive a clean fallback from '_foo._tcp' -> 'foo'
    token = stype.split(".", 1)[0].lstrip("_")
    if token and not is_junk_or_placeholder_name(token):
        return token
    return "service"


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
    """Return ``(friendly_name, quality_rank)`` from an mDNS observation."""
    stype = (obs.service_type or "").strip().lower()
    instance = sanitize_plain_text(obs.instance_name)
    txt = {str(k).lower(): sanitize_plain_text(v) for k, v in (obs.txt or {}).items()}

    if stype == "_home-assistant._tcp":
        loc = txt.get("location_name") or txt.get("friendly_name") or instance
        if loc and not is_junk_or_placeholder_name(loc):
            if "home assistant" in loc.lower():
                return loc, 100
            return f"Home Assistant · {loc}", 100
        return "Home Assistant", 95

    if stype == "_sonos._tcp":
        m = _SONOS_RINCON_RE.match(instance)
        if m and m.group("room"):
            room = sanitize_plain_text(m.group("room"))
            if room and not is_junk_or_placeholder_name(room):
                return room, 95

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

    if stype == "_esphomelib._tcp":
        fn = txt.get("friendly_name")
        if fn and not is_junk_or_placeholder_name(fn):
            return fn, 85
        if instance and not is_junk_or_placeholder_name(instance):
            return instance, 80
        return None, 0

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

    if stype in ("_workstation._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_smb._tcp"):
        cleaned = _BRACKET_MAC_RE.sub("", instance).strip()
        if cleaned and not is_junk_or_placeholder_name(cleaned):
            return cleaned, 75
        return None, 0

    if stype in ("_companion-link._tcp", "_airplay._tcp", "_raop._tcp"):
        cleaned = _BRACKET_MAC_RE.sub("", instance).strip()
        if cleaned and not is_junk_or_placeholder_name(cleaned):
            return cleaned, 70
        return None, 0

    if stype in _NOISE_MDNS_SERVICES:
        fn = txt.get("fn")
        if fn and not is_junk_or_placeholder_name(fn):
            return fn, 40
        return None, 0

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
# Honest presence model + downgrade hysteresis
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
        "recent_client",
    }
)
CAPABLE_NEGATIVE_SIGNALS: frozenset[str] = frozenset(
    {
        "capable_source_absent",
        "arp_probe_failed_repeated",
    }
)


def _parse_iso_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    s = str(ts).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_expired(expires_at: str | None, now_dt: datetime | None) -> bool:
    exp_dt = _parse_iso_utc(expires_at)
    if exp_dt is None or now_dt is None:
        return False
    return exp_dt <= now_dt


def evaluate_presence(evidence: Iterable[dict[str, Any]]) -> str:
    """Compute honest presence state from weighted fresh evidence.

    Guarantees:
      - ICMP timeout (``icmp_timeout``) NEVER marks a host ``offline``.
      - Neighbor ``STALE`` / ``DELAY`` / ``PROBE`` NEVER marks a host ``offline``.
      - Single passive neighbor ``FAILED`` NEVER marks a host ``offline``.
      - Stale batch observations (``stale_observation``) NEVER mark a host ``online``.
      - Positive fresh evidence always beats stale/negative signals.
    """
    signals = {
        str(e.get("signal") or "")
        for e in evidence
        if isinstance(e, dict) and not e.get("stale")
    }
    if signals & STRONG_POSITIVE_SIGNALS:
        return "online"
    if signals & MEDIUM_POSITIVE_SIGNALS:
        return "seen_recently"
    if signals & CAPABLE_NEGATIVE_SIGNALS:
        return "offline"
    return "unknown"


def apply_presence_hysteresis(
    raw_presence: str,
    previous_state: dict[str, Any] | None,
    *,
    min_offline_polls: int = 3,
) -> tuple[str, dict[str, Any]]:
    """Debounce downgrades to ``offline`` while applying positive upgrades immediately.

    Returns ``(effective_presence, next_state)`` where ``next_state`` can be
    persisted across collector ticks.
    """
    prev = previous_state if isinstance(previous_state, dict) else {}
    prev_presence = str(prev.get("presence") or "unknown")
    absent_streak = int(prev.get("absentStreak") or 0)

    if raw_presence in ("online", "seen_recently"):
        return raw_presence, {"presence": raw_presence, "absentStreak": 0}

    if raw_presence == "offline":
        next_streak = absent_streak + 1
        if prev_presence != "offline" and next_streak < max(1, min_offline_polls):
            return "unknown", {"presence": "unknown", "absentStreak": next_streak}
        return "offline", {"presence": "offline", "absentStreak": next_streak}

    # raw_presence == "unknown"
    return "unknown", {"presence": "unknown", "absentStreak": 0}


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
    alias = sanitize_plain_text(user_alias)
    if alias and not is_junk_or_placeholder_name(alias):
        return alias, "user_alias"

    for raw in verified_hostnames:
        cand = sanitize_plain_text(raw)
        if not cand or is_junk_or_placeholder_name(cand):
            continue
        label = cand.split(".", 1)[0] if (" " not in cand and "." in cand) else cand
        if label and not is_junk_or_placeholder_name(label):
            return label, "verified_hostname"

    for raw in local_dns_names:
        fqdn = normalize_fqdn(raw)
        if not fqdn or is_junk_or_placeholder_name(fqdn):
            continue
        label = short_dns_label(fqdn)
        if label and not is_junk_or_placeholder_name(label):
            return label, "local_dns"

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

    clean_vendor = sanitize_plain_text(vendor) if not randomized_mac else ""
    clean_ip = sanitize_plain_text(primary_ip)
    if clean_vendor and clean_ip:
        return f"{clean_vendor} {clean_ip}", "vendor_ip"

    if clean_ip:
        return clean_ip, "ip"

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
        self.macs: dict[str, dict[str, Any]] = {}
        self.local_ifaces: dict[str, dict[str, Any]] = {}
        self.addresses: dict[str, dict[str, Any]] = {}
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
        self.provider_identities: dict[tuple[str, str], dict[str, str]] = {}
        self.uplink_ref: str | None = None
        self.uplink_source: str | None = None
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
            if temporary:
                existing["temporary"] = True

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
        *,
        stale: bool = False,
    ) -> None:
        effective_signal = "stale_observation" if stale else signal
        effective_strength = "weak" if stale else strength
        sig_key = (effective_signal, source_id, detail, bool(stale))
        for existing in self.evidence:
            if (
                existing["signal"],
                existing["sourceId"],
                existing["detail"],
                bool(existing.get("stale")),
            ) == sig_key:
                return
        entry: dict[str, Any] = {
            "signal": effective_signal,
            "strength": effective_strength,
            "sourceId": source_id,
            "observedAt": observed_at,
            "detail": sanitize_plain_text(detail),
        }
        if stale:
            entry["stale"] = True
        self.evidence.append(entry)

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
                ev["signal"],
                ev["strength"],
                ev["sourceId"],
                ev["observedAt"],
                ev["detail"],
                stale=bool(ev.get("stale")),
            )
        for skey, svc in other.services.items():
            self.services.setdefault(skey, svc)
        self.source_ids |= other.source_ids
        self.provenances |= other.provenances
        if not self.explicit_vendor and other.explicit_vendor:
            self.explicit_vendor = other.explicit_vendor
        self.device_kinds |= other.device_kinds
        for pk, pv in other.provider_identities.items():
            self.provider_identities.setdefault(pk, pv)
        if not self.uplink_ref and other.uplink_ref:
            self.uplink_ref = other.uplink_ref
            self.uplink_source = other.uplink_source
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
    host_ids_by_fqdn: dict[str, set[str]]
    host_ids_by_short: dict[str, set[str]]
    host_by_client_id: dict[tuple[str, str], str]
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


def _compute_identity_anchor(acc: _HostAccumulator, primary_ip: str | None) -> str:
    """Compute a NIC-state-independent canonical identity anchor.

    Unlike ``primary_mac`` (which prefers whichever NIC is currently ``up``),
    this anchor sorts permanent MACs lexicographically so active-NIC switches
    on a multi-homed machine NEVER rotate its canonical host ID.
    """
    global_macs = sorted(m for m, info in acc.macs.items() if not info["randomizedMac"])
    rand_macs = sorted(m for m, info in acc.macs.items() if info["randomizedMac"])
    lan_ips = sorted(acc.addresses.keys())

    if acc.is_local_host:
        # The collector has exactly one local machine, even with removable NICs.
        return "local:self"

    if global_macs:
        return f"mac:{global_macs[0]}"
    if rand_macs:
        return f"rmac:{rand_macs[0]}"
    if lan_ips:
        return f"ip:{lan_ips[0]}"
    return f"ip:{primary_ip or acc.temp_key}"


def _classify_device_kind(raw_kind: str) -> str | None:
    """Classify a device_kind string via exact normalized phrase/token matching."""
    low = sanitize_plain_text(raw_kind).lower()
    if not low:
        return None
    if low in _INFRA_KIND_PHRASES:
        return "infra"
    tokens = set(_WORD_TOKENS_RE.findall(low))
    if tokens & _INFRA_KIND_TOKENS:
        return "infra"
    if tokens & _WORKSTATION_KIND_TOKENS:
        return "workstation"
    if tokens & _PERSONAL_KIND_TOKENS:
        return "personal"
    if tokens & _IOT_KIND_TOKENS:
        return "iot"
    return None


def _infer_role(acc: _HostAccumulator, randomized: bool, vendor: str | None) -> str:
    if acc.is_gateway or acc.is_resolver or acc.is_proxy_edge:
        return "infra"
    # Check explicit controller device kinds using exact token matching (never substring!)
    kind_roles = {r for dk in acc.device_kinds if (r := _classify_device_kind(dk)) is not None}
    for tier in ("infra", "workstation", "personal", "iot"):
        if tier in kind_roles:
            return tier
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
    previous_presence: dict[str, dict[str, Any]] | None = None,
    known_host_anchors: dict[str, str] | None = None,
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
        Optional supplemental evidence lists keyed by canonical IP or MAC.
    previous_presence:
        Optional prior per-host presence hysteresis state keyed by ``host:<id>``.
    known_host_anchors:
        Optional mapping of persisted anchor/MAC keys to canonical ``host:<id>``
        values for cross-revision identity reconciliation.
    """
    now = now_iso or utc_now_iso()
    now_dt = _parse_iso_utc(now)
    aliases_map = {str(k).lower(): str(v) for k, v in (user_aliases or {}).items()}
    anchor_map = {str(k).lower(): str(v) for k, v in (known_host_anchors or {}).items()}
    batch_list = list(batches)

    accumulators: list[_HostAccumulator] = []
    by_mac: dict[str, _HostAccumulator] = {}
    by_ip: dict[str, _HostAccumulator] = {}
    local_acc: _HostAccumulator | None = None

    # Centralized IP-conflict tracking across ALL observation sources:
    # conflict_ips: IPs claimed by >=2 distinct MACs (or split across >=2 hosts)
    # conflict_records: keyed by IP so 3+ MACs aggregate into ONE conflict entry
    conflict_ips: set[str] = set()
    conflict_records: dict[str, dict[str, Any]] = {}
    ip_mac_claimants: dict[str, set[str]] = {}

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

    def _resolve_claim_accumulator(
        nip: NormalizedIP | None,
        mac: str | None,
        *,
        source_id: str,
        observed_at: str,
        owner: _HostAccumulator | None = None,
    ) -> _HostAccumulator | None:
        """Register one claim. Only undisputed IPs can identify a host on their own."""
        ip = nip.ip if nip else None
        if ip in conflict_ips and not mac and owner is None:
            return None
        prior = by_ip.get(ip) if ip else None
        acc = owner or (by_mac.get(mac) if mac else None)
        if prior and prior is not acc:
            if acc is None and (not mac or not prior.macs or mac in prior.macs):
                acc = prior
            elif acc and not prior.macs and not prior.is_local_host:
                acc = _merge_acc(acc, prior)
        if acc is None:
            acc = _new_acc(f"mac:{mac}" if mac else f"ip:{ip}", observed_at)
        if mac:
            by_mac[mac] = acc
        if not ip:
            return acc

        macs = ip_mac_claimants.setdefault(ip, set())
        if mac:
            macs.add(mac)
        if ip in conflict_ips or (ip in by_ip and by_ip[ip] is not acc):
            conflict_ips.add(ip)
            by_ip.pop(ip, None)
            rec = conflict_records.setdefault(ip, {
                "kind": "ip_conflict", "ip": ip, "sourceId": source_id,
                "observedAt": observed_at, "provenance": "derived",
            })
            rec["macs"] = sorted(macs)
            rec["observedAt"] = max(observed_at, rec["observedAt"])
        else:
            by_ip[ip] = acc
        return acc

    # Gather observations tagged with batch staleness (skip disabled batches)
    iface_obs: list[tuple[InterfaceObservation, bool]] = []
    neigh_obs: list[tuple[NeighborObservation, bool]] = []
    client_obs: list[tuple[ClientObservation, bool]] = []
    mdns_obs: list[tuple[MdnsObservation, bool]] = []
    lease_obs: list[tuple[DhcpLeaseObservation, bool]] = []
    dns_obs: list[tuple[DnsRecordObservation, bool]] = []
    resolver_obs: list[tuple[ResolverStatusObservation, bool]] = []
    route_obs: list[tuple[ProxyRouteObservation, bool]] = []

    for batch in batch_list:
        if batch.status == "disabled":
            continue
        is_stale = batch.status not in ("ok", "partial")
        for obs in batch.observations:
            if isinstance(obs, InterfaceObservation):
                iface_obs.append((obs, is_stale))
            elif isinstance(obs, NeighborObservation):
                neigh_obs.append((obs, is_stale))
            elif isinstance(obs, ClientObservation):
                client_obs.append((obs, is_stale))
            elif isinstance(obs, MdnsObservation):
                mdns_obs.append((obs, is_stale))
            elif isinstance(obs, DhcpLeaseObservation):
                lease_obs.append((obs, is_stale))
            elif isinstance(obs, DnsRecordObservation):
                dns_obs.append((obs, is_stale))
            elif isinstance(obs, ResolverStatusObservation):
                resolver_obs.append((obs, is_stale))
            elif isinstance(obs, ProxyRouteObservation):
                route_obs.append((obs, is_stale))

    # 1. Local & remote host interfaces first
    for obs, is_stale in iface_obs:
        if obs.is_virtual or is_virtual_interface(obs.name):
            continue
        mac = normalize_mac(obs.mac)
        if obs.is_local_host:
            if local_acc is None:
                local_acc = _new_acc(f"local:{obs.host_name or 'localhost'}", obs.observed_at)
                local_acc.is_local_host = True
            acc = local_acc
        else:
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
                stale=is_stale,
            )
        valid_addrs: list[str] = []
        for addr_entry in obs.addresses:
            nip = normalize_ip(addr_entry.get("ip"))
            if nip is None or not nip.is_lan_eligible:
                continue
            acc = _resolve_claim_accumulator(
                nip, mac, owner=acc, source_id=obs.source_id, observed_at=obs.observed_at
            )
            acc.add_address(
                nip,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                prefix_len=addr_entry.get("prefixLen"),
                temporary=bool(addr_entry.get("temporary")),
                iface_key=mac or obs.name,
            )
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
    for obs, is_stale in neigh_obs:
        if is_virtual_interface(obs.interface):
            continue
        nip = normalize_ip(obs.ip)
        if nip is None or not nip.is_lan_eligible:
            continue
        mac = normalize_mac(obs.mac)
        states = tuple(str(s).upper() for s in (obs.states or ()))
        state_set = set(states)
        is_unresolved_only = (not mac) and bool(state_set <= {"FAILED", "INCOMPLETE"} or not state_set)

        if is_unresolved_only:
            existing_by_ip = by_ip.get(nip.ip)
            if existing_by_ip is not None:
                sig = "neighbor_failed_once" if "FAILED" in state_set else "neighbor_incomplete"
                existing_by_ip.add_evidence(
                    sig,
                    "weak",
                    obs.source_id,
                    obs.observed_at,
                    f"neighbor {','.join(states) or 'INCOMPLETE'} on {obs.interface}",
                    stale=is_stale,
                )
            continue

        acc = _resolve_claim_accumulator(nip, mac, source_id=obs.source_id, observed_at=obs.observed_at)
        if acc is None:
            continue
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
        if mac:
            acc.add_mac(
                mac,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                ip=nip.ip,
            )
        if obs.hostname:
            fqdn = normalize_fqdn(obs.hostname)
            if fqdn and not is_junk_or_placeholder_name(fqdn):
                if fqdn not in acc.local_dns_names:
                    acc.local_dns_names.append(fqdn)
                acc.add_alias(fqdn, "ptr", obs.source_id, demoted=False)
            else:
                acc.add_alias(obs.hostname, "ptr", obs.source_id, demoted=True)

        if "REACHABLE" in state_set:
            acc.add_evidence(
                "neighbor_reachable",
                "strong",
                obs.source_id,
                obs.observed_at,
                f"neighbor REACHABLE on {obs.interface}",
                stale=is_stale,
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
                stale=is_stale,
            )
        elif state_set & {"PERMANENT", "NOARP"}:
            acc.add_evidence(
                "neighbor_permanent",
                "medium",
                obs.source_id,
                obs.observed_at,
                f"neighbor {','.join(states)} on {obs.interface}",
                stale=is_stale,
            )
        elif "FAILED" in state_set:
            acc.add_evidence(
                "neighbor_failed_once",
                "weak",
                obs.source_id,
                obs.observed_at,
                f"neighbor FAILED on {obs.interface}",
                stale=is_stale,
            )

    def _recent(timestamp: str) -> bool:
        instant = _parse_iso_utc(timestamp)
        return bool(instant and now_dt and 0 <= (now_dt - instant).total_seconds() <= 300)

    # 3. Controller / network client observations
    for obs, is_stale in client_obs:
        nip = normalize_ip(obs.ip) if obs.ip else None
        if nip is not None and not nip.is_lan_eligible:
            nip = None
        mac = normalize_mac(obs.mac) if obs.mac else None
        if nip is None and mac is None:
            continue

        acc = _resolve_claim_accumulator(nip, mac, source_id=obs.source_id, observed_at=obs.observed_at)
        if acc is None:
            continue
        acc.touch(obs.observed_at, obs.source_id, obs.provenance)
        if obs.is_gateway:
            acc.is_gateway = True
        if obs.device_kind:
            acc.device_kinds.add(sanitize_plain_text(obs.device_kind))
        if obs.vendor and not (mac and is_randomized_mac(mac)):
            acc.explicit_vendor = sanitize_plain_text(obs.vendor)
        if obs.client_id:
            cid = sanitize_plain_text(obs.client_id)
            if cid:
                acc.provider_identities[(obs.source_id, cid)] = {
                    "sourceId": obs.source_id,
                    "clientId": cid,
                    "scope": sanitize_plain_text(obs.scope) or "lan",
                }
        if obs.uplink_id:
            acc.uplink_ref = sanitize_plain_text(obs.uplink_id)
            acc.uplink_source = obs.source_id
        if nip is not None:
            acc.add_address(
                nip,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                iface_key=mac,
            )
        if mac:
            acc.add_mac(
                mac,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                ip=nip.ip if nip else None,
            )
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
        if obs.connected is True and (not obs.last_seen or _recent(obs.last_seen)):
            acc.add_evidence(
                "unifi_connected",
                "strong",
                obs.source_id,
                obs.observed_at,
                "controller reports client connected",
                stale=is_stale,
            )
        elif obs.last_query and _recent(obs.last_query):
            acc.add_evidence(
                "recent_query",
                "medium",
                obs.source_id,
                obs.observed_at,
                f"recent DNS query ({obs.last_query})",
                stale=is_stale,
            )

        elif obs.last_seen and _recent(obs.last_seen):
            acc.add_evidence("recent_client", "medium", obs.source_id, obs.last_seen,
                             "controller recently saw client", stale=is_stale)

    # 4. DHCP leases (centralized IP conflict + expiration awareness)
    for obs, is_stale in lease_obs:
        nip = normalize_ip(obs.ip)
        if nip is None or not nip.is_lan_eligible:
            continue
        mac = normalize_mac(obs.mac) if obs.mac else None
        acc = _resolve_claim_accumulator(nip, mac, source_id=obs.source_id, observed_at=obs.observed_at)
        if acc is None:
            continue
        acc.touch(obs.observed_at, obs.source_id, obs.provenance)
        acc.add_address(
            nip,
            source_id=obs.source_id,
            observed_at=obs.observed_at,
            provenance=obs.provenance,
            iface_key=mac,
        )
        if mac:
            acc.add_mac(
                mac,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                ip=nip.ip,
            )
        if obs.hostname:
            clean = sanitize_plain_text(obs.hostname)
            if clean and not is_junk_or_placeholder_name(clean):
                if clean not in acc.verified_hostnames:
                    acc.verified_hostnames.append(clean)
                acc.add_alias(clean, "dhcp_hostname", obs.source_id, demoted=False)
            elif clean:
                acc.add_alias(clean, "dhcp_hostname", obs.source_id, demoted=True)
        if obs.is_static:
            acc.add_evidence(
                "static_lease_only",
                "weak",
                obs.source_id,
                obs.observed_at,
                f"static DHCP reservation ({obs.source_id})",
                stale=is_stale,
            )
        elif _is_expired(obs.expires_at, now_dt):
            acc.add_evidence(
                "dhcp_expired",
                "weak",
                obs.source_id,
                obs.observed_at,
                f"expired DHCP lease ({obs.expires_at})",
                stale=is_stale,
            )
        else:
            acc.add_evidence(
                "dhcp_active_lease",
                "medium",
                obs.source_id,
                obs.observed_at,
                f"active DHCP lease ({obs.source_id})",
                stale=is_stale,
            )

    # 5. mDNS / DNS-SD observations:
    # Partition grouped addresses by established address ownership BEFORE attaching
    # so randomized-MAC or distinct hosts sharing a generic mDNS ad stay isolated!
    def _attach_mdns_to_acc(
        acc: _HostAccumulator,
        obs: MdnsObservation,
        nips: list[NormalizedIP],
        mac: str | None,
        is_stale: bool,
    ) -> None:
        acc.touch(obs.observed_at, obs.source_id, obs.provenance)
        for nip in nips:
            acc.add_address(
                nip,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
                iface_key=mac,
            )
        if mac:
            acc.add_mac(
                mac,
                source_id=obs.source_id,
                observed_at=obs.observed_at,
                provenance=obs.provenance,
            )
            for nip in nips:
                if nip.ip not in acc.macs[mac]["addresses"]:
                    acc.macs[mac]["addresses"].append(nip.ip)
            by_mac[mac] = acc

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

        friendly, rank = extract_mdns_friendly_name(obs)
        if friendly:
            acc.mdns_friendly.append((friendly, rank))
            acc.add_alias(friendly, "mdns_friendly", obs.source_id, demoted=False)
        elif obs.instance_name:
            acc.add_alias(obs.instance_name, "mdns_instance", obs.source_id, demoted=True)

        stype = obs.service_type.lower()
        if stype not in _NOISE_MDNS_SERVICES:
            svc_name = clean_service_display_name(friendly or obs.instance_name, stype)
            skey = (stype, svc_name, obs.port)
            acc.services[skey] = {
                "name": svc_name,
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
            stale=is_stale,
        )

    # Establish explicit MAC claims before processing grouped, address-only ads.
    for obs, is_stale in sorted(mdns_obs, key=lambda pair: not extract_mac_from_mdns(pair[0])):
        if is_virtual_interface(obs.interface):
            continue
        mac = extract_mac_from_mdns(obs)
        buckets: dict[_HostAccumulator, list[NormalizedIP]] = {}
        unknown = []
        for raw in obs.addresses:
            nip = normalize_ip(raw)
            if not nip or not nip.is_lan_eligible or (not mac and nip.ip in conflict_ips):
                continue
            if not mac and nip.ip not in by_ip:
                unknown.append(nip)
                continue
            acc = _resolve_claim_accumulator(
                nip, mac, source_id=obs.source_id, observed_at=obs.observed_at
            )
            if acc:
                buckets.setdefault(acc, []).append(nip)

        # One IPv4 and one IPv6 can describe a single dual-stack host. With
        # multiple possible owners never attach extra addresses by list order.
        for nip in unknown:
            owner = None
            if len(buckets) == 1:
                candidate, held = next(iter(buckets.items()))
                if all(n.family != nip.family for n in held):
                    owner = candidate
            acc = _resolve_claim_accumulator(
                nip, None, owner=owner, source_id=obs.source_id, observed_at=obs.observed_at
            )
            if acc:
                buckets.setdefault(acc, []).append(nip)
        for acc, nips in buckets.items():
            _attach_mdns_to_acc(acc, obs, nips, mac, is_stale)

    # 6. Multi-homed conservative consolidation:
    # Unify two non-randomized hosts ONLY with strong corroboration:
    #   (a) shared explicit controller (sourceId, clientId), OR
    #   (b) shared non-generic workstation/SSH mDNS hostname AND exact same
    #       3-octet OUI prefix AND adjacent NIC MAC distance <= 16 (e.g.
    #       Raspberry Pi eth0+wlan0 or dual-port NIC).
    # NEVER merge purely on vendor string + hostname, and NEVER merge randomized MACs!
    by_controller_cid: dict[tuple[str, str], _HostAccumulator] = {}
    for acc in list(accumulators):
        if acc not in accumulators:
            continue
        if any(m["randomizedMac"] for m in acc.macs.values()):
            continue
        for ckey in list(acc.provider_identities.keys()):
            other = by_controller_cid.get(ckey)
            if other is None:
                by_controller_cid[ckey] = acc
            elif other is not acc and not (acc.addresses.keys() & other.addresses.keys()):
                _merge_acc(other, acc)
                break

    workstation_groups: dict[str, list[_HostAccumulator]] = {}
    for acc in list(accumulators):
        if acc not in accumulators:
            continue
        if not acc.macs or any(m["randomizedMac"] for m in acc.macs.values()):
            continue
        ws_names = [
            alias["value"]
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
        if _is_generic_hostname(short_dns_label(anchor_name)):
            continue
        existing_group = workstation_groups.setdefault(anchor_name, [])
        merged_into: _HostAccumulator | None = None
        for other in existing_group:
            if other not in accumulators or other is acc:
                continue
            if acc.addresses.keys() & other.addresses.keys():
                continue
            if any(
                _are_adjacent_same_oui_macs(ma, mb)
                for ma in acc.macs
                for mb in other.macs
            ):
                _merge_acc(other, acc)
                merged_into = other
                break
        if merged_into is None:
            existing_group.append(acc)

    # 7. Attach local DNS A/AAAA names and resolver/proxy-edge badges
    resolver_ips: set[str] = set()
    for robs, _is_stale in resolver_obs:
        nip = normalize_ip(robs.address)
        if nip and nip.is_lan_eligible:
            resolver_ips.add(nip.ip)

    proxy_edge_ips: set[str] = set()
    for pobs, _is_stale in route_obs:
        if pobs.proxy_host_ip:
            nip = normalize_ip(pobs.proxy_host_ip)
            if nip and nip.is_lan_eligible:
                proxy_edge_ips.add(nip.ip)

    for ip in resolver_ips:
        if ip in by_ip and ip not in conflict_ips:
            by_ip[ip].is_resolver = True
    for ip in proxy_edge_ips:
        if ip in by_ip and ip not in conflict_ips:
            by_ip[ip].is_proxy_edge = True

    for dobs, _is_stale in dns_obs:
        if not dobs.enabled:
            continue
        rtype = dobs.record_type.upper()
        owner = normalize_fqdn(dobs.owner)
        if not owner or owner.startswith("*."):
            continue
        if rtype in ("A", "AAAA"):
            nip = normalize_ip(dobs.value)
            if nip and nip.ip not in conflict_ips and nip.ip in by_ip:
                acc = by_ip[nip.ip]
                if not is_junk_or_placeholder_name(owner):
                    if owner not in acc.local_dns_names:
                        acc.local_dns_names.append(owner)
                    acc.add_alias(owner, "dns_record", dobs.source_id, demoted=False)

    # 8. Attach supplemental evidence (only for unambiguous IP/MAC keys)
    if extra_evidence:
        for key, ev_list in extra_evidence.items():
            clean_key = str(key).strip().lower()
            target_acc = (
                by_ip.get(clean_key) if clean_key not in conflict_ips else None
            ) or by_mac.get(clean_key)
            if target_acc is None:
                continue
            for ev in ev_list:
                target_acc.add_evidence(
                    str(ev.get("signal") or ""),
                    str(ev.get("strength") or "weak"),
                    str(ev.get("sourceId") or "local:probe"),
                    str(ev.get("observedAt") or now),
                    str(ev.get("detail") or ""),
                    stale=bool(ev.get("stale")),
                )

    # 9. Finalize canonical Host, Interface, and Address lists
    hosts: list[dict[str, Any]] = []
    interfaces: list[dict[str, Any]] = []
    addresses: list[dict[str, Any]] = []
    host_by_ip: dict[str, str] = {}
    host_by_mac: dict[str, str] = {}
    host_ids_by_fqdn: dict[str, set[str]] = {}
    host_ids_by_short: dict[str, set[str]] = {}
    host_by_client_id: dict[tuple[str, str], str] = {}
    local_host_id: str | None = None
    gateway_host_id: str | None = None
    host_ids_by_conflict_ip: dict[str, list[str]] = {}
    addr_ids_by_conflict_ip: dict[str, list[str]] = {}
    natural_ids = {_stable_id("host", _compute_identity_anchor(a, _pick_primary_ip(a.addresses)))
                   for a in accumulators}
    assigned_ids: set[str] = set()

    for acc in accumulators:
        primary_ip = _pick_primary_ip(acc.addresses)
        primary_mac = _pick_primary_mac(acc.macs)
        if not primary_ip and not primary_mac and not acc.is_local_host:
            continue

        # State-independent canonical anchor & deterministic host ID
        host_anchor = _compute_identity_anchor(acc, primary_ip)
        reconciled_id = anchor_map.get(host_anchor.lower())
        if not reconciled_id:
            for mac in sorted(acc.macs):
                if f"mac:{mac}" in anchor_map:
                    reconciled_id = anchor_map[f"mac:{mac}"]
                    break
        host_id = reconciled_id or _stable_id("host", host_anchor)
        if host_id in assigned_ids or host_id in natural_ids:
            host_id = _stable_id("host", host_anchor)
        assigned_ids.add(host_id)

        all_macs = list(acc.macs.values())
        randomized = bool(all_macs) and all(m["randomizedMac"] for m in all_macs)
        vendor: str | None = None
        if not randomized:
            vendor = next((m["vendor"] for m in all_macs if m["vendor"]), None) or acc.explicit_vendor

        user_alias = aliases_map.get(host_id.lower())
        if not user_alias:
            for mac in sorted(acc.macs):
                if f"mac:{mac}" in aliases_map:
                    user_alias = aliases_map[f"mac:{mac}"]
                    break
        if not user_alias:
            for ip in sorted(acc.addresses):
                if ip not in conflict_ips and f"ip:{ip}" in aliases_map:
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

        raw_presence = evaluate_presence(acc.evidence)
        presence = raw_presence
        state = {"absentStreak": 0}
        if previous_presence and host_id in previous_presence:
            presence, state = apply_presence_hysteresis(raw_presence, previous_presence[host_id])

        role = _infer_role(acc, randomized, vendor)

        # Build canonical Interface objects for this host (carrying explicit addressIds)
        iface_ids: list[str] = []
        iface_id_by_key: dict[str, str] = {}
        iface_objs_by_id: dict[str, dict[str, Any]] = {}
        for mac in sorted(acc.macs):
            minfo = acc.macs[mac]
            iid = f"if:{mac}"
            iface_ids.append(iid)
            iface_id_by_key[mac] = iid
            if minfo.get("name"):
                iface_id_by_key[str(minfo["name"])] = iid
            iface_obj = {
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
                "addressIds": [],
                "sourceId": minfo["sourceId"],
                "observedAt": minfo["observedAt"],
                "provenance": minfo["provenance"],
            }
            interfaces.append(iface_obj)
            iface_objs_by_id[iid] = iface_obj
            host_by_mac[mac] = host_id

        for ifname, info in sorted(acc.local_ifaces.items()):
            iid = f"if:{host_id}:{ifname}"
            iface_ids.append(iid)
            iface_id_by_key[ifname] = iid
            iface_obj = {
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
                "addressIds": [],
                "sourceId": info["sourceId"],
                "observedAt": info["observedAt"],
                "provenance": info["provenance"],
            }
            interfaces.append(iface_obj)
            iface_objs_by_id[iid] = iface_obj

        # Build canonical Address objects (guaranteed unique IDs even under conflicts)
        addr_ids: list[str] = []
        for ip in sorted(acc.addresses):
            ainfo = acc.addresses[ip]
            aid = f"addr:{host_id}:{ip}" if ip in conflict_ips else f"addr:{ip}"
            addr_ids.append(aid)
            linked_iface_id = iface_id_by_key.get(str(ainfo.get("ifaceKey") or ""))
            if linked_iface_id and linked_iface_id in iface_objs_by_id:
                iface_objs_by_id[linked_iface_id]["addressIds"].append(aid)
            addresses.append(
                {
                    "id": aid,
                    "hostId": host_id,
                    "interfaceId": linked_iface_id,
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
            if ip in conflict_ips:
                host_ids_by_conflict_ip.setdefault(ip, []).append(host_id)
                addr_ids_by_conflict_ip.setdefault(ip, []).append(aid)
            else:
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
        # Populate exact-FQDN and single-label multimaps ONLY from real DNS / verified hostnames
        # (NEVER from display aliases alone, and NEVER mapping api.example.org -> api.lan!)
        for name in dns_names:
            fqdn = normalize_fqdn(name)
            if fqdn:
                host_ids_by_fqdn.setdefault(fqdn, set()).add(host_id)
                short = short_dns_label(fqdn)
                if short and not _is_generic_hostname(short):
                    host_ids_by_short.setdefault(short, set()).add(host_id)
        for alias in acc.aliases.values():
            if alias["demoted"] or alias["kind"] not in ("hostname", "dhcp_hostname"):
                continue
            fqdn = normalize_fqdn(alias["value"])
            if fqdn:
                host_ids_by_fqdn.setdefault(fqdn, set()).add(host_id)
                host_ids_by_short.setdefault(short_dns_label(fqdn), set()).add(host_id)

        for (_src, cid), _pinfo in acc.provider_identities.items():
            host_by_client_id[(_src, cid)] = host_id

        provenance = (
            "observed"
            if "observed" in acc.provenances
            else ("configured" if "configured" in acc.provenances else "derived")
        )

        hosts.append(
            {
                "id": host_id,
                "identityAnchor": host_anchor,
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
                "absentStreak": state["absentStreak"],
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
                "providerIdentities": sorted(
                    acc.provider_identities.values(),
                    key=lambda p: (p["sourceId"], p["clientId"]),
                ),
                "uplinkRef": acc.uplink_ref,
                "uplinkSourceId": acc.uplink_source,
                "uplinkHostId": None,
                "badges": badges,
                "mergeSuggestions": [],
                "firstSeen": acc.first_seen,
                "lastSeen": acc.last_seen,
                "sourceIds": sorted(acc.source_ids),
                "provenance": provenance,
            }
        )

    # Resolve observed controller uplinkRef -> uplinkHostId
    for host in hosts:
        uref = host.get("uplinkRef")
        if not uref:
            continue
        target = host_by_client_id.get((host["uplinkSourceId"], uref)) or host_by_mac.get(normalize_mac(uref) or "") or host_by_ip.get(uref)
        if target and target != host["id"]:
            host["uplinkHostId"] = target

    # Finalize deduplicated conflict entries with actual canonical hostIds & addressIds
    conflicts: list[dict[str, Any]] = []
    for ip in sorted(conflict_records):
        rec = dict(conflict_records[ip])
        rec["hostIds"] = sorted(set(host_ids_by_conflict_ip.get(ip, ())))
        rec["addressIds"] = sorted(set(addr_ids_by_conflict_ip.get(ip, ())))
        conflicts.append(rec)

    # Build unambiguous exact-FQDN lookup map for callers needing 1:1 lookup
    host_by_name: dict[str, str] = {
        fqdn: next(iter(hids))
        for fqdn, hids in host_ids_by_fqdn.items()
        if len(hids) == 1
    }

    # 10. Conservative merge suggestions for randomized-MAC hosts
    _attach_conservative_merge_suggestions(hosts)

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
        host_ids_by_fqdn=host_ids_by_fqdn,
        host_ids_by_short=host_ids_by_short,
        host_by_client_id=host_by_client_id,
        local_host_id=local_host_id,
        gateway_host_id=gateway_host_id,
        conflicts=conflicts,
    )


def _merge_corroboration_signals(host: dict[str, Any]) -> tuple[set[str], set[str]]:
    mdns_hosts = {
        short_dns_label(a["value"])
        for a in host.get("aliases") or ()
        if a.get("kind") == "mdns_host" and not a.get("demoted") and a.get("value")
    }
    service_types = {
        str(s.get("serviceType") or "").lower()
        for s in host.get("services") or ()
        if s.get("serviceType")
    }
    return mdns_hosts, service_types


def _attach_conservative_merge_suggestions(hosts: list[dict[str, Any]]) -> None:
    """Suggest conservative merges for rotated randomized-MAC hosts.

    Strict invariants:
      - NEVER suggest merging two hosts that are both currently ``online``.
      - Require an additional stable corroborating signal beyond display name
        alone (shared non-generic mDNS ``host_target`` OR shared non-empty
        service-type profile).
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
            a_hosts, a_svcs = _merge_corroboration_signals(a)
            for b in group[i + 1 :]:
                if a["presence"] == "online" and b["presence"] == "online":
                    continue
                b_hosts, b_svcs = _merge_corroboration_signals(b)
                shared_hosts = {h for h in (a_hosts & b_hosts) if not _is_generic_hostname(h)}
                shared_svcs = a_svcs & b_svcs
                if not shared_hosts and not shared_svcs:
                    continue
                corroboration = (
                    f"mDNS host '{sorted(shared_hosts)[0]}'"
                    if shared_hosts
                    else f"service profile {sorted(shared_svcs)[0]}"
                )
                a["mergeSuggestions"].append(
                    {
                        "candidateHostId": b["id"],
                        "reason": f"Shared name '{a['displayName']}' and {corroboration} with non-concurrent randomized MAC",
                        "confidence": "medium",
                    }
                )
                b["mergeSuggestions"].append(
                    {
                        "candidateHostId": a["id"],
                        "reason": f"Shared name '{b['displayName']}' and {corroboration} with non-concurrent randomized MAC",
                        "confidence": "medium",
                    }
                )
