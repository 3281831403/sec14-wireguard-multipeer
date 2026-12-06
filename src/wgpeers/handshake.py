"""WireGuard multi peer handshake, key derivation and transport routing.

A peer table lists each peer public key, its allowed source prefixes and its
endpoint.  An initiation names a sender index, an ephemeral public key, the
initiator static key, a timestamp and an authentication tag over those fields.
A transport packet names the receiver index, a counter, a source address and a
payload.  Admission checks the tag and the timestamp, derives the transport key
from the two ephemeral keys and the static keys, advances the per peer counter,
and routes the source address back to the very peer that owns the key.  The walk
is parse, handshake, derive, replay, route and emit; a refusal stops at its own
stage, keeps the stages already walked, leaves the caller's counters untouched
and publishes nothing.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid wireguard record"
STAGES = ("parse", "handshake", "derive", "replay", "route", "emit")
HEX_PATTERN = re.compile(r"[0-9a-f]+")
BLOB_PATTERN = re.compile(r"[0-9a-fA-F]+")
DIGITS = re.compile(r"[0-9]+")
IPV4_PATTERN = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
ENDPOINT_PATTERN = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[0-9]{1,5}")
MAX_RECORD = 8192
MAX_PEERS = 8
MAX_PREFIXES = 8
DEFAULT_SKEW = 120


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit)
    if len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def _blob(value, limit):
    text = _text(value, limit).lower()
    if len(text) % 2 or not BLOB_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def _uint(value, limit):
    text = _text(value, 12)
    if not DIGITS.fullmatch(text):
        raise ValueError(ERROR)
    if len(text) > 1 and text.startswith("0"):
        raise ValueError(ERROR)
    number = int(text)
    if number > limit:
        raise ValueError(ERROR)
    return number


def _ipv4(value):
    text = _text(value, 16)
    if not IPV4_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    parts = tuple(int(item) for item in text.split("."))
    if any(part > 255 for part in parts):
        raise ValueError(ERROR)
    return parts


def _snapshot(value):
    return dict(value) if isinstance(value, dict) else {}


def _network(text):
    body = _text(text, 24)
    address, sep, length = body.partition("/")
    if not sep:
        raise ValueError(ERROR)
    prefix = _uint(length, 32)
    return {"address": _ipv4(address), "length": prefix}


def parse_peer_table(text):
    """Decode the peer table and close its allowed prefixes."""
    body = _text(text, MAX_RECORD)
    peers = []
    seen_networks = set()
    for chunk in body.split(";"):
        fields = {}
        for part in chunk.split("|"):
            name, sep, value = part.partition("=")
            if not sep or not value or name in fields:
                raise ValueError(ERROR)
            if name not in ("pubkey", "allowed", "endpoint"):
                raise ValueError(ERROR)
            fields[name] = value
        if len(fields) != 3:
            raise ValueError(ERROR)
        pubkey = _hex(fields["pubkey"], 64)
        if len(pubkey) != 64:
            raise ValueError(ERROR)
        allowed = []
        own = set()
        for item in fields["allowed"].split(","):
            network = _network(item)
            key = (network["address"], network["length"])
            if key in seen_networks:
                raise ValueError(ERROR)
            own.add(key)
            allowed.append(network)
        if not 1 <= len(allowed) <= MAX_PREFIXES:
            raise ValueError(ERROR)
        endpoint = _text(fields["endpoint"], 32)
        if not ENDPOINT_PATTERN.fullmatch(endpoint):
            raise ValueError(ERROR)
        host, _, port = endpoint.partition(":")
        _ipv4(host)
        if not 0 <= int(port) <= 65535:
            raise ValueError(ERROR)
        if any(peer["pubkey"] == pubkey for peer in peers):
            raise ValueError(ERROR)
        seen_networks.update(own)
        peers.append(
            {"pubkey": pubkey, "allowed": tuple(allowed), "endpoint": endpoint}
        )
    if not 1 <= len(peers) <= MAX_PEERS:
        raise ValueError(ERROR)
    return tuple(peers)


def render_allowed(peer):
    """Render a peer prefix list in its declared order."""
    return ",".join(
        "%d.%d.%d.%d/%d"
        % (
            network["address"][0],
            network["address"][1],
            network["address"][2],
            network["address"][3],
            network["length"],
        )
        for network in peer["allowed"]
    )


def parse_handshake(text):
    """Decode one initiation message."""
    body = _text(text, MAX_RECORD)
    fields = {}
    for chunk in body.split(";"):
        name, sep, value = chunk.partition("=")
        if not sep or not value or name in fields:
            raise ValueError(ERROR)
        if name not in ("type", "sender", "ephemeral", "static", "timestamp", "mac1"):
            raise ValueError(ERROR)
        fields[name] = value
    if len(fields) != 6 or fields["type"] != "1":
        raise ValueError(ERROR)
    ephemeral = _hex(fields["ephemeral"], 64)
    static = _hex(fields["static"], 64)
    if len(ephemeral) != 64 or len(static) != 64:
        raise ValueError(ERROR)
    mac1 = _hex(fields["mac1"], 32)
    if len(mac1) != 32:
        raise ValueError(ERROR)
    return {
        "type": 1,
        "sender": _uint(fields["sender"], 4294967295),
        "ephemeral": ephemeral,
        "static": static,
        "timestamp": _uint(fields["timestamp"], 4102444800),
        "mac1": mac1,
    }


def parse_transport(text):
    """Decode one transport packet."""
    body = _text(text, MAX_RECORD)
    fields = {}
    for chunk in body.split(";"):
        name, sep, value = chunk.partition("=")
        if not sep or not value or name in fields:
            raise ValueError(ERROR)
        if name not in ("type", "receiver", "counter", "src", "payload"):
            raise ValueError(ERROR)
        fields[name] = value
    if len(fields) != 5 or fields["type"] != "4":
        raise ValueError(ERROR)
    payload = _blob(fields["payload"], 2048)
    if len(payload) < 2:
        raise ValueError(ERROR)
    return {
        "type": 4,
        "receiver": _uint(fields["receiver"], 4294967295),
        "counter": _uint(fields["counter"], 1099511627775),
        "src": _ipv4(fields["src"]),
        "payload": payload,
    }


def build_transcript(messages):
    """Hash the handshake transcript with a four byte length per message."""
    if not isinstance(messages, (list, tuple)) or not messages:
        raise ValueError(ERROR)
    buffer = bytearray()
    for message in messages:
        raw = _text(message, MAX_RECORD).encode("ascii")
        buffer += len(raw).to_bytes(4, "big")
        buffer += raw
    return hashlib.sha256(bytes(buffer)).hexdigest()


def compute_mac1(handshake, secret):
    """Derive the authentication tag over the initiation fields."""
    key = bytes.fromhex(_blob(secret, 128))
    message = build_transcript(
        [
            str(handshake["sender"]),
            handshake["ephemeral"],
            handshake["static"],
            str(handshake["timestamp"]),
        ]
    )
    return hmac.new(key, bytes.fromhex(message), hashlib.sha256).hexdigest()[:32]


def verify_mac1(handshake, secret):
    """Check the initiation tag over its whole width."""
    expected = compute_mac1(handshake, secret)
    if not hmac.compare_digest(handshake["mac1"], expected):
        return {"state": "rejected", "reason": "bad_mac1", "mac": ""}
    return {"state": "ok", "reason": "", "mac": handshake["mac1"]}


def derive_keys(handshake, responder_ephemeral, secret, psk=None):
    """Derive the transport key from both ephemerals and the static key."""
    responder = _blob(responder_ephemeral, 64)
    if len(responder) != 64:
        raise ValueError(ERROR)
    chaining = build_transcript(
        [handshake["static"], handshake["ephemeral"], responder]
    )
    key = hmac.new(bytes.fromhex(_blob(secret, 128)), bytes.fromhex(chaining), hashlib.sha256)
    transport = key.hexdigest()
    if psk:
        transport = hmac.new(
            bytes.fromhex(transport), bytes.fromhex(_blob(psk, 64)), hashlib.sha256
        ).hexdigest()
    return {"chaining": chaining, "transport": transport[:32]}


def check_counter(transport, pubkey, counters):
    """Advance the per peer counter only when it strictly increases."""
    state = _snapshot(counters)
    last = int(state.get(pubkey, -1))
    if transport["counter"] <= last:
        return {"state": "rejected", "reason": "replayed_counter", "next": state}
    advance = dict(state)
    advance[pubkey] = int(transport["counter"])
    return {"state": "ok", "reason": "", "next": advance}


def _prefix_match(address, network, length):
    if length == 0:
        return True
    for index in range(4):
        shift = 8
        while shift:
            mask = 1 << (shift - 1)
            left = 1 if network["address"][index] & mask else 0
            right = 1 if address[index] & mask else 0
            if left != right:
                return False
            shift -= 1
            length -= 1
            if length == 0:
                return True
    return True


def route_lookup(peers, address):
    """Pick the peer with the longest allowed prefix for one address."""
    result = {"state": "rejected", "reason": "", "peer": ""}
    octets = _ipv4(".".join(str(item) for item in address))
    best = ""
    best_length = -1
    for peer in peers:
        for network in peer["allowed"]:
            if network["length"] <= best_length:
                continue
            if _prefix_match(octets, network, network["length"]):
                best = peer["pubkey"]
                best_length = network["length"]
    if best_length < 0:
        result["reason"] = "no_route"
        return result
    result.update(state="ok", peer=best)
    return result


def _reject(result, stage, reason):
    result.update(
        state="rejected",
        stage=stage,
        reason=reason,
        stages=list(STAGES[: STAGES.index(stage) + 1]),
        peer="",
        transport="",
        counter=0,
    )
    return result


def process_packet(handshake_text, peer_table, transport_text, secret, now, counters, policy=None):
    """Walk parse, handshake, derive, replay, route and emit for one packet."""
    policy = policy if isinstance(policy, dict) else {}
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "peer": "",
        "transport": "",
        "counter": 0,
        "next_counters": _snapshot(counters),
    }
    try:
        peers = parse_peer_table(peer_table)
        handshake = parse_handshake(handshake_text)
        transport = parse_transport(transport_text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_record")
    match = [peer for peer in peers if peer["pubkey"] == handshake["static"]]
    if not match:
        return _reject(result, "handshake", "unknown_peer")
    peer = match[0]
    checked = verify_mac1(handshake, secret)
    if checked["state"] != "ok":
        return _reject(result, "handshake", checked["reason"])
    skew = int(policy.get("skew", DEFAULT_SKEW))
    if abs(now - handshake["timestamp"]) > skew:
        return _reject(result, "handshake", "stale_handshake")
    try:
        keys = derive_keys(
            handshake,
            policy.get("responder_ephemeral", ""),
            secret,
            policy.get("psk"),
        )
    except (TypeError, ValueError):
        return _reject(result, "derive", "malformed_ephemeral")
    counter = check_counter(transport, peer["pubkey"], counters)
    if counter["state"] != "ok":
        return _reject(result, "replay", counter["reason"])
    routed = route_lookup(peers, transport["src"])
    if routed["state"] != "ok":
        return _reject(result, "route", routed["reason"])
    if routed["peer"] != peer["pubkey"]:
        return _reject(result, "route", "source_mismatch")
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        peer=peer["pubkey"],
        transport=keys["transport"],
        counter=transport["counter"],
        next_counters=counter["next"],
    )
    return result