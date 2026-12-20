"""Read-only parsers for common share links and local proxy-profile formats.

Endpoint metadata is always emitted. Supported formats may additionally yield a
hidden in-memory sing-box outbound for user-requested proxy checks; credentials
never appear in reprs, logs, tables, or exported reports. Subscription URLs and
original configuration text are discarded.
"""

from __future__ import annotations

import base64
import configparser
import hashlib
import ipaddress
import json
import re
import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .models import Node

MAX_PROFILE_BYTES = 24 * 1024 * 1024
MAX_TEXT_CHARS = 3_000_000
MAX_DB_CELL_CHARS = 1_000_000
MAX_DB_ROWS_PER_TABLE = 5_000
MAX_DB_TEXT_TOTAL = 16_000_000

_URI_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9+.-])"
    r"(?:vless|vmess|trojan(?:-go)?|ssr?|socks(?:4a?|5h?)?|http|hysteria2|hy2|tuic|wireguard)"
    r"://[^\s\"'<>]+"
)
_B64_RE = re.compile(r"[A-Za-z0-9_+/=-]+\Z")
_HOST_RE = re.compile(r"^[^\s/@?#\\]+$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)

_PROTOCOL_ALIASES = {
    "vless": "vless",
    "vmess": "vmess",
    "trojan": "trojan",
    "trojan-go": "trojan",
    "ss": "ss",
    "shadowsocks": "ss",
    "ssr": "ssr",
    "socks": "socks5",
    "socks5": "socks5",
    "socks5h": "socks5",
    "socks4": "socks4",
    "socks4a": "socks4",
    "http": "http",
    "hysteria": "hy2",
    "hysteria2": "hy2",
    "hy2": "hy2",
    "tuic": "tuic",
    "wireguard": "wireguard",
    "amneziawg": "amneziawg",
    "amnezia-wg": "amneziawg",
}

_HOST_KEYS = ("server", "address", "add", "host", "hostname", "ip", "serveraddress")
_PORT_KEYS = ("port", "serverport", "remoteport")
_NAME_KEYS = ("name", "remarks", "remark", "tag", "ps", "profile")
_PROTOCOL_KEYS = ("type", "protocol", "proxytype", "outboundtype")
_TCP_PROTOCOLS = frozenset(
    {"vless", "vmess", "trojan", "ss", "ssr", "socks4", "socks5", "http"}
)


def _normal_key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).casefold())


def _clean_name(value: Any, fallback: str) -> str:
    if value is None:
        return fallback
    text = " ".join(str(value).split())
    text = "".join(ch for ch in text if ch.isprintable())[:120]
    return text or fallback


def _normal_protocol(value: Any) -> str | None:
    if value is None:
        return None
    return _PROTOCOL_ALIASES.get(str(value).strip().casefold())


def _make_node(
    protocol: Any,
    host: Any,
    port: Any,
    name: Any,
    client: str,
    core_outbound: dict[str, Any] | None = None,
) -> Node | None:
    normalized_protocol = _normal_protocol(protocol)
    if not normalized_protocol or host is None or port is None:
        return None

    host_text = str(host).strip().strip("[]").rstrip(".")
    if not host_text or len(host_text) > 253 or not _HOST_RE.fullmatch(host_text):
        return None
    try:
        port_number = int(str(port).strip())
    except (TypeError, ValueError):
        return None
    if not 1 <= port_number <= 65535:
        return None

    try:
        host_text = ipaddress.ip_address(host_text).compressed
    except ValueError:
        if ":" in host_text:
            return None
        try:
            host_text = host_text.encode("idna").decode("ascii").casefold()
        except UnicodeError:
            return None
        labels = host_text.split(".")
        if not host_text or not all(_DNS_LABEL_RE.fullmatch(label) for label in labels):
            return None

    label = _clean_name(name, host_text)
    core_profile_key = ""
    if core_outbound:
        canonical = json.dumps(core_outbound, sort_keys=True, separators=(",", ":"))
        core_profile_key = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return Node(
        name=label,
        protocol=normalized_protocol,
        host=host_text,
        port=port_number,
        clients=(client,) if client else (),
        aliases=(),
        core_outbound=core_outbound,
        core_profile_key=core_profile_key,
    )


def _decode_b64(value: str) -> str | None:
    compact = "".join(value.split())
    if (
        len(compact) < 12
        or len(compact) > MAX_TEXT_CHARS
        or not _B64_RE.fullmatch(compact)
    ):
        return None
    padded = compact + "=" * ((-len(compact)) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
        decoded = raw.decode("utf-8-sig")
    except (ValueError, UnicodeDecodeError):
        return None
    if not decoded:
        return None
    printable = sum(char.isprintable() or char in "\r\n\t" for char in decoded)
    if printable / max(1, len(decoded)) < 0.82:
        return None
    return decoded


def _uri_tokens(text: str) -> Iterable[str]:
    for match in _URI_RE.finditer(text):
        token = match.group(0).rstrip(".,;)]}>")
        if token:
            yield token


def _parse_authority(authority: str) -> tuple[str | None, int | None]:
    try:
        parsed = urlsplit("//" + authority)
        host = parsed.hostname
        port = parsed.port
        return host, port
    except ValueError:
        return None, None


def _query_value(
    query: dict[str, list[str]], *keys: str, default: str | None = None
) -> str | None:
    normalized = {key.casefold(): values for key, values in query.items()}
    for key in keys:
        values = normalized.get(key.casefold())
        if values:
            return values[0]
    return default


def _as_bool(value: Any) -> bool:
    return str(value).strip().casefold() in {"1", "true", "yes", "on"}


def _tls_config(
    *,
    enabled: bool,
    server_name: str | None = None,
    insecure: Any = False,
    fingerprint: str | None = None,
    alpn: str | None = None,
    reality_public_key: str | None = None,
    reality_short_id: str | None = None,
) -> dict[str, Any] | None:
    if not enabled:
        return None
    tls: dict[str, Any] = {"enabled": True}
    if server_name:
        tls["server_name"] = server_name
    if _as_bool(insecure):
        tls["insecure"] = True
    if fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    if alpn:
        tls["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
    if reality_public_key:
        reality = {"enabled": True, "public_key": reality_public_key}
        if reality_short_id:
            reality["short_id"] = reality_short_id
        tls["reality"] = reality
    return tls


def _link_transport(
    network: str | None,
    *,
    path: str | None = None,
    host_header: str | None = None,
    service_name: str | None = None,
) -> tuple[dict[str, Any] | None, bool]:
    kind = (network or "tcp").casefold()
    if kind in {"", "tcp", "raw"}:
        return None, True
    if kind == "ws":
        transport: dict[str, Any] = {"type": "ws"}
        if path:
            transport["path"] = path
        if host_header:
            transport["headers"] = {"Host": host_header}
        return transport, True
    if kind in {"grpc", "gun"}:
        transport = {"type": "grpc"}
        if service_name:
            transport["service_name"] = service_name
        return transport, True
    if kind in {"http", "h2"}:
        transport = {"type": "http"}
        if path:
            transport["path"] = path
        if host_header:
            transport["host"] = [host_header]
        return transport, True
    return None, False


def _link_outbound(
    scheme: str,
    parsed: Any,
    host: str,
    port: int,
    query: dict[str, list[str]],
) -> dict[str, Any] | None:
    protocol = _normal_protocol(scheme)
    if protocol not in {
        "vless",
        "trojan",
        "ss",
        "socks4",
        "socks5",
        "http",
        "hy2",
        "tuic",
    }:
        return None

    sing_box_type = (
        "socks"
        if protocol in {"socks4", "socks5"}
        else "hysteria2"
        if protocol == "hy2"
        else protocol
    )
    outbound: dict[str, Any] = {
        "type": sing_box_type,
        "tag": "vpn-audit-out",
        "server": host,
        "server_port": port,
    }
    if protocol in {"socks4", "socks5"}:
        outbound["version"] = "4" if protocol == "socks4" else "5"
    username = unquote(parsed.username or "")
    password = unquote(parsed.password or "")

    if protocol == "vless":
        if not username:
            return None
        outbound["uuid"] = username
        flow = _query_value(query, "flow")
        if flow:
            outbound["flow"] = flow
    elif protocol == "trojan":
        if not username:
            return None
        outbound["password"] = username
    elif protocol == "ss":
        if _query_value(query, "plugin"):
            return None
        method, secret = _ss_credentials(parsed)
        if not method or secret is None:
            return None
        outbound.update(method=method, password=secret)
    elif protocol in {"socks4", "socks5", "http"}:
        if username:
            outbound["username"] = username
        if password:
            outbound["password"] = password
    elif protocol == "hy2":
        secret = password or username
        if not secret:
            return None
        outbound["password"] = secret
        obfs_type = _query_value(query, "obfs")
        obfs_password = _query_value(query, "obfs-password", "obfs_password")
        if obfs_type and obfs_password:
            outbound["obfs"] = {"type": obfs_type, "password": obfs_password}
    elif protocol == "tuic":
        if not username or not password:
            return None
        outbound["uuid"] = username
        outbound["password"] = password
        congestion = _query_value(query, "congestion_control")
        relay_mode = _query_value(query, "udp_relay_mode")
        if congestion:
            outbound["congestion_control"] = congestion
        if relay_mode:
            outbound["udp_relay_mode"] = relay_mode

    if protocol in {"vless", "vmess", "trojan", "hy2", "tuic"}:
        security = (_query_value(query, "security") or "").casefold()
        tls_enabled = security not in {"", "none", "false", "0"}
        if protocol in {"trojan", "hy2", "tuic"} and not security:
            tls_enabled = True
        if protocol == "vless" and security == "xtls":
            return None
        reality_public_key = (
            _query_value(query, "pbk", "publickey") if security == "reality" else None
        )
        reality_short_id = (
            _query_value(query, "sid", "shortid") if security == "reality" else None
        )
        if security == "reality" and not reality_public_key:
            return None
        tls = _tls_config(
            enabled=tls_enabled,
            server_name=_query_value(query, "sni", "servername") or host,
            insecure=_query_value(query, "allowinsecure", "insecure", default="false"),
            fingerprint=_query_value(query, "fp", "fingerprint"),
            alpn=_query_value(query, "alpn"),
            reality_public_key=reality_public_key,
            reality_short_id=reality_short_id,
        )
        if tls:
            outbound["tls"] = tls

    if protocol in {"vless", "vmess", "trojan"}:
        transport, supported = _link_transport(
            _query_value(query, "type", "network"),
            path=_query_value(query, "path"),
            host_header=_query_value(query, "host"),
            service_name=_query_value(query, "servicename", "service_name"),
        )
        if not supported:
            return None
        if transport:
            outbound["transport"] = transport
    return outbound


def _ss_credentials(parsed: Any) -> tuple[str | None, str | None]:
    username = unquote(parsed.username or "")
    password = unquote(parsed.password or "")
    if username and password:
        return username, password

    payload = username or parsed.netloc
    decoded = _decode_b64(unquote(payload))
    if decoded:
        auth = decoded.rsplit("@", 1)[0] if "@" in decoded else decoded
        if ":" in auth:
            method, secret = auth.split(":", 1)
            return method, secret
    if ":" in username:
        return tuple(username.split(":", 1))  # type: ignore[return-value]
    return None, None


def _vmess_outbound(
    config: dict[str, Any], host: str, port: int
) -> dict[str, Any] | None:
    uuid = str(config.get("id") or config.get("uuid") or "")
    if not uuid:
        return None
    outbound: dict[str, Any] = {
        "type": "vmess",
        "tag": "vpn-audit-out",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": str(config.get("scy") or config.get("security") or "auto"),
    }
    try:
        outbound["alter_id"] = int(config.get("aid") or config.get("alterId") or 0)
    except (TypeError, ValueError):
        outbound["alter_id"] = 0
    tls_value = str(config.get("tls") or "").casefold()
    tls = _tls_config(
        enabled=tls_value in {"tls", "true", "1"},
        server_name=str(config.get("sni") or config.get("host") or host),
        insecure=config.get("allowInsecure", False),
        fingerprint=config.get("fp"),
    )
    if tls:
        outbound["tls"] = tls
    transport, supported = _link_transport(
        str(config.get("net") or "tcp"),
        path=str(config.get("path") or "") or None,
        host_header=str(config.get("host") or "") or None,
        service_name=str(config.get("serviceName") or "") or None,
    )
    if not supported:
        return None
    if transport:
        outbound["transport"] = transport
    return outbound


def parse_share_link(link: str, client: str = "") -> Node | None:
    """Parse a supported URI without retaining its credentials or query string."""

    token = link.strip().rstrip(".,;)]}>")
    try:
        parsed = urlsplit(token)
    except ValueError:
        return None
    scheme = parsed.scheme.casefold()
    protocol = _normal_protocol(scheme)
    if not protocol:
        return None

    name = unquote(parsed.fragment) if parsed.fragment else None
    host: str | None = None
    port: int | str | None = None
    vmess_config: dict[str, Any] | None = None
    query = parse_qs(parsed.query, keep_blank_values=True)

    if scheme == "vmess":
        payload = token[len(parsed.scheme) + 3 :].split("#", 1)[0]
        decoded = _decode_b64(payload)
        if not decoded:
            return None
        try:
            decoded_config = json.loads(decoded)
        except json.JSONDecodeError:
            return None
        if not isinstance(decoded_config, dict):
            return None
        vmess_config = decoded_config
        host = (
            decoded_config.get("add")
            or decoded_config.get("address")
            or decoded_config.get("server")
        )
        port = decoded_config.get("port")
        name = decoded_config.get("ps") or decoded_config.get("name") or name

    elif scheme == "ssr":
        payload = (
            token[len(parsed.scheme) + 3 :]
            .split("#", 1)[0]
            .split("?", 1)[0]
            .rstrip("/")
        )
        decoded = _decode_b64(payload)
        if not decoded:
            return None
        core = decoded.split("/?", 1)[0].split("/", 1)[0]
        fields = core.split(":")
        if len(fields) < 2:
            return None
        host, port = fields[0].strip("[]"), fields[1]
        if not name and len(fields) >= 4:
            name = "ShadowsocksR"

    elif scheme == "ss":
        try:
            host, port = parsed.hostname, parsed.port
        except ValueError:
            host, port = None, None
        if not host or not port:
            authority = parsed.netloc.split("#", 1)[0]
            decoded = _decode_b64(authority)
            if decoded:
                host, port = _parse_authority(decoded)
                if not host or not port:
                    # Legacy form: method:password:hostname:port.
                    fields = decoded.rsplit(":", 2)
                    if len(fields) == 3:
                        host, port = fields[1], fields[2]

    else:
        if scheme == "http" and not (
            parsed.username or parsed.password or parsed.fragment
        ):
            return None
        try:
            host, port = parsed.hostname, parsed.port
        except ValueError:
            return None
        if port is None:
            query = dict(
                pair.split("=", 1) for pair in parsed.query.split("&") if "=" in pair
            )
            port = query.get("port")

    node = _make_node(protocol, host, port, name, client)
    if not node:
        return None
    if vmess_config is not None:
        core_outbound = _vmess_outbound(vmess_config, node.host, node.port)
    else:
        core_outbound = _link_outbound(scheme, parsed, node.host, node.port, query)
    if core_outbound:
        return _make_node(
            protocol, node.host, node.port, node.name, client, core_outbound
        )
    return node


def _uri_nodes(text: str, client: str) -> list[Node]:
    nodes: list[Node] = []
    for token in _uri_tokens(text):
        node = parse_share_link(token, client)
        if node:
            nodes.append(node)
    return nodes


def _lookup(mapping: dict[str, Any], keys: tuple[str, ...]) -> Any:
    normalized = {_normal_key(key): value for key, value in mapping.items()}
    for key in keys:
        value = normalized.get(_normal_key(key))
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            return value
    return None


def _parse_endpoint(value: Any) -> tuple[str | None, int | None]:
    if not isinstance(value, str):
        return None, None
    return _parse_authority(value.strip())


def _mapping_value(mapping: dict[str, Any], *keys: str) -> Any:
    normalized = {_normal_key(key): value for key, value in mapping.items()}
    for key in keys:
        if _normal_key(key) in normalized:
            return normalized[_normal_key(key)]
    return None


def _clash_outbound(
    mapping: dict[str, Any], protocol: str | None, host: str, port: int
) -> dict[str, Any] | None:
    """Build a sing-box outbound from a Clash-style proxy mapping."""

    protocol = _normal_protocol(protocol)
    if protocol not in {
        "vless",
        "vmess",
        "trojan",
        "ss",
        "socks4",
        "socks5",
        "http",
        "hy2",
        "tuic",
    }:
        return None
    sing_box_type = (
        "socks"
        if protocol in {"socks4", "socks5"}
        else "hysteria2"
        if protocol == "hy2"
        else protocol
    )
    outbound: dict[str, Any] = {
        "type": sing_box_type,
        "tag": "vpn-audit-out",
        "server": host,
        "server_port": port,
    }
    if protocol in {"socks4", "socks5"}:
        outbound["version"] = "4" if protocol == "socks4" else "5"

    if protocol == "vless":
        user_id = _lookup(mapping, ("uuid", "id"))
        if not user_id:
            return None
        outbound["uuid"] = str(user_id)
        flow = _lookup(mapping, ("flow",))
        if flow:
            outbound["flow"] = str(flow)
    elif protocol == "vmess":
        user_id = _lookup(mapping, ("uuid", "id"))
        if not user_id:
            return None
        outbound["uuid"] = str(user_id)
        outbound["security"] = str(_lookup(mapping, ("cipher", "security")) or "auto")
        alter_id = _lookup(mapping, ("alterid", "aid")) or 0
        try:
            outbound["alter_id"] = int(alter_id)
        except (TypeError, ValueError):
            outbound["alter_id"] = 0
    elif protocol == "trojan":
        password = _lookup(mapping, ("password",))
        if not password:
            return None
        outbound["password"] = str(password)
    elif protocol == "ss":
        if _lookup(mapping, ("plugin",)):
            return None
        method = _lookup(mapping, ("cipher", "method"))
        password = _lookup(mapping, ("password",))
        if not method or password is None:
            return None
        outbound.update(method=str(method), password=str(password))
    elif protocol in {"socks4", "socks5", "http"}:
        username = _lookup(mapping, ("username", "user"))
        password = _lookup(mapping, ("password", "pass"))
        if username:
            outbound["username"] = str(username)
        if password:
            outbound["password"] = str(password)
    elif protocol == "hy2":
        password = _lookup(mapping, ("password", "auth"))
        if not password:
            return None
        outbound["password"] = str(password)
        obfs_data = _mapping_value(mapping, "obfs")
        if isinstance(obfs_data, dict):
            obfs_type = _lookup(obfs_data, ("type",))
            obfs_password = _lookup(obfs_data, ("password",))
        else:
            obfs_type = obfs_data
            obfs_password = _lookup(mapping, ("obfs-password", "obfs_password"))
        if obfs_type and obfs_password:
            outbound["obfs"] = {"type": str(obfs_type), "password": str(obfs_password)}
    elif protocol == "tuic":
        user_id = _lookup(mapping, ("uuid", "id"))
        password = _lookup(mapping, ("password",))
        if not user_id or password is None:
            return None
        outbound["uuid"] = str(user_id)
        outbound["password"] = str(password)
        congestion = _lookup(mapping, ("congestion-control", "congestion_control"))
        relay_mode = _lookup(mapping, ("udp-relay-mode", "udp_relay_mode"))
        if congestion:
            outbound["congestion_control"] = str(congestion)
        if relay_mode:
            outbound["udp_relay_mode"] = str(relay_mode)

    if protocol in {"vless", "vmess", "trojan", "hy2", "tuic"}:
        tls_data = _mapping_value(mapping, "tls")
        if isinstance(tls_data, dict):
            enabled_value = _mapping_value(tls_data, "enabled")
            tls_enabled = True if enabled_value is None else _as_bool(enabled_value)
        elif tls_data is None:
            tls_enabled = protocol in {"trojan", "hy2", "tuic"}
        else:
            tls_enabled = _as_bool(tls_data)
        reality = _mapping_value(mapping, "reality-opts", "reality")
        reality = reality if isinstance(reality, dict) else {}
        server_name = (
            (
                _lookup(tls_data, ("servername", "server-name", "sni"))
                if isinstance(tls_data, dict)
                else None
            )
            or _lookup(mapping, ("servername", "server-name", "sni"))
            or host
        )
        fingerprint = (
            _lookup(tls_data, ("client-fingerprint", "fingerprint"))
            if isinstance(tls_data, dict)
            else None
        ) or _lookup(mapping, ("client-fingerprint", "fingerprint"))
        alpn = (
            _mapping_value(tls_data, "alpn")
            if isinstance(tls_data, dict)
            else _mapping_value(mapping, "alpn")
        )
        if isinstance(alpn, list):
            alpn = ",".join(str(item) for item in alpn)
        tls = _tls_config(
            enabled=tls_enabled,
            server_name=str(server_name),
            insecure=(
                _mapping_value(tls_data, "skip-cert-verify", "insecure")
                if isinstance(tls_data, dict)
                else _mapping_value(mapping, "skip-cert-verify", "insecure")
            ),
            fingerprint=str(fingerprint) if fingerprint else None,
            alpn=str(alpn) if alpn else None,
            reality_public_key=_lookup(reality, ("public-key", "public_key")),
            reality_short_id=_lookup(reality, ("short-id", "short_id")),
        )
        if tls:
            if reality and not tls.get("reality"):
                return None
            outbound["tls"] = tls
        elif reality:
            return None

    if protocol in {"vless", "vmess", "trojan"}:
        network = _lookup(mapping, ("network", "net"))
        ws_options = _mapping_value(mapping, "ws-opts", "ws_opts")
        grpc_options = _mapping_value(mapping, "grpc-opts", "grpc_opts")
        headers = (
            _mapping_value(ws_options, "headers")
            if isinstance(ws_options, dict)
            else None
        )
        host_header = (
            _lookup(headers, ("host",)) if isinstance(headers, dict) else None
        ) or _lookup(mapping, ("host",))
        path = (
            _lookup(ws_options, ("path",)) if isinstance(ws_options, dict) else None
        ) or _lookup(mapping, ("path",))
        service_name = (
            _lookup(grpc_options, ("grpc-service-name", "service-name", "service_name"))
            if isinstance(grpc_options, dict)
            else None
        )
        transport, supported = _link_transport(
            str(network or ("ws" if ws_options else "grpc" if grpc_options else "tcp")),
            path=str(path) if path else None,
            host_header=str(host_header) if host_header else None,
            service_name=str(service_name) if service_name else None,
        )
        if not supported:
            return None
        if transport:
            outbound["transport"] = transport
    return outbound


def _walk_structured(
    value: Any,
    client: str,
    inherited_protocol: str | None = None,
    inherited_name: str | None = None,
    seen: set[int] | None = None,
    budget: list[int] | None = None,
) -> list[Node]:
    if seen is None:
        seen = set()
    if budget is None:
        budget = [100_000]
    budget[0] -= 1
    if budget[0] <= 0:
        return []

    nodes: list[Node] = []
    if isinstance(value, dict):
        identity = id(value)
        if identity in seen:
            return nodes
        seen.add(identity)

        own_protocol = _normal_protocol(_lookup(value, _PROTOCOL_KEYS))
        protocol = own_protocol or inherited_protocol
        own_name = _lookup(value, _NAME_KEYS)
        name = str(own_name) if own_name is not None else inherited_name

        host = _lookup(value, _HOST_KEYS)
        port = _lookup(value, _PORT_KEYS)
        node = _make_node(protocol, host, port, name, client)
        if node:
            core_outbound = _clash_outbound(value, protocol, node.host, node.port)
            if core_outbound:
                node = (
                    _make_node(
                        protocol, node.host, node.port, node.name, client, core_outbound
                    )
                    or node
                )
            nodes.append(node)

        if protocol in {"wireguard", "amneziawg"}:
            endpoint = _lookup(value, ("endpoint",))
            endpoint_host, endpoint_port = _parse_endpoint(endpoint)
            endpoint_node = _make_node(
                protocol, endpoint_host, endpoint_port, name, client
            )
            if endpoint_node:
                nodes.append(endpoint_node)

        for key, child in value.items():
            if isinstance(child, str):
                nodes.extend(_uri_nodes(child, client))
                if _normal_key(key) in {"endpoint"} and protocol in {
                    "wireguard",
                    "amneziawg",
                }:
                    endpoint_host, endpoint_port = _parse_endpoint(child)
                    endpoint_node = _make_node(
                        protocol, endpoint_host, endpoint_port, name, client
                    )
                    if endpoint_node:
                        nodes.append(endpoint_node)
            elif isinstance(child, (dict, list, tuple)):
                nodes.extend(
                    _walk_structured(child, client, protocol, name, seen, budget)
                )

    elif isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in seen:
            return nodes
        seen.add(identity)
        for child in value:
            nodes.extend(
                _walk_structured(
                    child, client, inherited_protocol, inherited_name, seen, budget
                )
            )

    return nodes


def _structured_nodes(text: str, client: str) -> list[Node]:
    stripped = text.lstrip("\ufeff\r\n \t")
    likely_structured = stripped.startswith(("{", "[")) or bool(
        re.search(
            r"(?im)^\s*(?:proxies|outbounds|proxy-providers|servers)\s*:",
            stripped[:20_000],
        )
    )
    if not likely_structured or len(text) > MAX_TEXT_CHARS:
        return []

    value: Any = None
    try:
        value = json.loads(text)
    except (json.JSONDecodeError, UnicodeDecodeError):
        try:
            import yaml
        except ImportError:
            return []
        try:
            value = yaml.safe_load(text)
        except (yaml.YAMLError, RecursionError, ValueError, TypeError):
            return []
    except (RecursionError, ValueError, TypeError):
        return []

    return _walk_structured(value, client)


def _wireguard_nodes(text: str, client: str) -> list[Node]:
    if "endpoint" not in text.casefold():
        return []
    nodes: list[Node] = []
    try:
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        parser.optionxform = str
        parser.read_string(text)
        for section in parser.sections():
            values = {key.casefold(): value for key, value in parser.items(section)}
            endpoint = values.get("endpoint")
            if not endpoint:
                continue
            host, port = _parse_endpoint(endpoint)
            node = _make_node("wireguard", host, port, section, client)
            if node:
                nodes.append(node)
    except (configparser.Error, ValueError):
        pass

    if not nodes:
        for match in re.finditer(r"(?im)^\s*Endpoint\s*=\s*([^\s#;]+)", text):
            host, port = _parse_endpoint(match.group(1))
            node = _make_node("wireguard", host, port, "Peer", client)
            if node:
                nodes.append(node)
    return nodes


def parse_text(text: str, client: str = "", _depth: int = 0) -> list[Node]:
    """Parse URI lists, JSON/Xray objects, Clash YAML, and WireGuard text."""

    if not text or len(text) > MAX_TEXT_CHARS:
        return []
    content = text.lstrip("\ufeff")
    nodes = _uri_nodes(content, client)
    nodes.extend(_structured_nodes(content, client))
    nodes.extend(_wireguard_nodes(content, client))

    if not nodes and _depth < 1:
        decoded = _decode_b64(content)
        if decoded and decoded != content:
            nodes.extend(parse_text(decoded, client, _depth + 1))
    return nodes


def _parse_sqlite(path: Path, client: str) -> list[Node]:
    nodes: list[Node] = []
    total_text = 0
    uri_path = path.resolve().as_posix()
    # Quote URI-reserved characters while keeping Windows drive separators intact.
    from urllib.parse import quote

    database_uri = "file:" + quote(uri_path, safe="/:\\") + "?mode=ro"
    connection = sqlite3.connect(database_uri, uri=True, timeout=1.0)
    try:
        connection.execute("PRAGMA query_only = ON")
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        for (table_name,) in tables:
            if not isinstance(table_name, str) or table_name.startswith("sqlite_"):
                continue
            safe_name = table_name.replace('"', '""')
            try:
                cursor = connection.execute(
                    f'SELECT * FROM "{safe_name}" LIMIT {MAX_DB_ROWS_PER_TABLE}'
                )
                for row in cursor:
                    for cell in row:
                        if (
                            not isinstance(cell, str)
                            or not cell
                            or len(cell) > MAX_DB_CELL_CHARS
                        ):
                            continue
                        total_text += len(cell)
                        if total_text > MAX_DB_TEXT_TOTAL:
                            return nodes
                        nodes.extend(parse_text(cell, client))
            except sqlite3.DatabaseError:
                continue
    finally:
        connection.close()
    return nodes


def parse_profile_file(path: Path, client: str = "") -> list[Node]:
    """Parse one bounded local profile file; SQLite databases are opened read-only."""

    try:
        if path.is_symlink() or not path.is_file():
            return []
        size = path.stat().st_size
        if size <= 0 or size > MAX_PROFILE_BYTES:
            return []
        with path.open("rb") as handle:
            prefix = handle.read(16)
    except OSError:
        return []

    if prefix.startswith(b"SQLite format 3\x00") or path.suffix.casefold() in {
        ".db",
        ".sqlite",
        ".sqlite3",
    }:
        try:
            return _parse_sqlite(path, client)
        except (OSError, sqlite3.DatabaseError, ValueError):
            return []

    try:
        raw = path.read_bytes()
    except OSError:
        return []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", errors="replace")
    return parse_text(text, client)
