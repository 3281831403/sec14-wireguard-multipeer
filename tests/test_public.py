"""Public smoke tests for WireGuard multi peer admission."""

from __future__ import annotations

import pytest

from wgpeers import (
    STAGES,
    build_transcript,
    check_counter,
    compute_mac1,
    derive_keys,
    parse_handshake,
    parse_peer_table,
    parse_transport,
    process_packet,
    render_allowed,
    route_lookup,
    verify_mac1,
)

KA = "aa" * 32
KB = "bb" * 32
KC = "cc" * 32
SECRET = "5c" * 32
EPH = "ee" * 32
RESP = "dd" * 32
RESP2 = "ff" * 32
NOW = 1780272000
PEERS = (
    "pubkey=%s|allowed=10.0.0.0/8|endpoint=192.0.2.1:51820;"
    "pubkey=%s|allowed=10.1.0.0/16|endpoint=192.0.2.2:51820;"
    "pubkey=%s|allowed=0.0.0.0/0|endpoint=192.0.2.3:51820" % (KA, KB, KC)
)
DRAFT = "type=1;sender=7;ephemeral=%s;static=%s;timestamp=%d;mac1=%s" % (
    EPH,
    KA,
    NOW,
    "00" * 16,
)
MAC = compute_mac1(parse_handshake(DRAFT), SECRET)
HANDSHAKE = DRAFT.replace("00" * 16, MAC)
TRANSPORT = "type=4;receiver=7;counter=3;src=10.8.1.1;payload=aabb"
POLICY = {"skew": 120, "responder_ephemeral": RESP}


def transport_at(counter: int, src: str = "10.8.1.1") -> str:
    return "type=4;receiver=7;counter=%d;src=%s;payload=aabb" % (counter, src)


def test_peer_table_closes_prefixes_and_keys() -> None:
    peers = parse_peer_table(PEERS)
    assert len(peers) == 3
    assert peers[1]["pubkey"] == KB
    assert peers[1]["allowed"] == ({"address": (10, 1, 0, 0), "length": 16},)
    assert render_allowed(peers[1]) == "10.1.0.0/16"
    assert render_allowed(peers[2]) == "0.0.0.0/0"
    for broken in (
        PEERS.replace("|allowed=10.1.0.0/16", "|allowed=10.0.0.0/8"),
        PEERS.replace("10.1.0.0/16", "10.1.0.0/33"),
        PEERS.replace(KA, KA.upper()),
        PEERS + ";pubkey=%s|allowed=10.9.0.0/16|endpoint=192.0.2.4:51820" % KA,
        PEERS.replace("|endpoint=192.0.2.1:51820", "|endpoint=192.0.2.1"),
        PEERS.replace("|endpoint=192.0.2.1:51820", "|extra=1"),
    ):
        with pytest.raises(ValueError):
            parse_peer_table(broken)


def test_handshake_tag_covers_every_field() -> None:
    handshake = parse_handshake(HANDSHAKE)
    assert handshake["sender"] == 7
    assert handshake["ephemeral"] == EPH
    assert handshake["static"] == KA
    assert handshake["timestamp"] == NOW
    assert verify_mac1(handshake, SECRET)["state"] == "ok"
    tampered = HANDSHAKE.replace(MAC, MAC[:8] + ("0" if MAC[8] != "0" else "1") + MAC[9:])
    assert verify_mac1(parse_handshake(tampered), SECRET)["reason"] == "bad_mac1"
    for broken in (
        HANDSHAKE.replace(EPH, EPH.upper()),
        HANDSHAKE.replace("type=1", "type=2"),
        HANDSHAKE.replace(EPH, EPH[:62]),
        HANDSHAKE.replace("mac1=" + MAC, "mac1=" + MAC[:30]),
        HANDSHAKE + ";sender=8",
    ):
        with pytest.raises(ValueError):
            parse_handshake(broken)
    transport = parse_transport(TRANSPORT)
    assert transport["counter"] == 3
    assert transport["src"] == (10, 8, 1, 1)
    assert parse_transport(TRANSPORT.replace("counter=3", "counter=0"))["counter"] == 0
    with pytest.raises(ValueError):
        parse_transport(TRANSPORT.replace("payload=aabb", "payload=aab"))
    with pytest.raises(ValueError):
        parse_transport(TRANSPORT.replace("type=4", "type=1"))


def test_transport_key_follows_the_declared_order() -> None:
    handshake = parse_handshake(HANDSHAKE)
    keys = derive_keys(handshake, RESP, SECRET)
    assert keys["chaining"] == build_transcript([KA, EPH, RESP])
    assert len(keys["transport"]) == 32
    other = derive_keys(handshake, RESP2, SECRET)
    assert other["transport"] != keys["transport"]
    assert other["chaining"] != keys["chaining"]
    with_psk = derive_keys(handshake, RESP, SECRET, "77" * 32)
    assert with_psk["transport"] != keys["transport"]
    with pytest.raises(ValueError):
        derive_keys(handshake, RESP[:62], SECRET)


def test_counter_must_strictly_increase_per_peer() -> None:
    packet = parse_transport(transport_at(3))
    first = check_counter(packet, KA, {})
    assert first["next"] == {KA: 3}
    repeat = check_counter(packet, KA, {KA: 3})
    assert repeat["reason"] == "replayed_counter"
    assert repeat["next"] == {KA: 3}
    other = check_counter(parse_transport(transport_at(4)), KA, {KA: 3, KB: 9})
    assert other["next"] == {KA: 4, KB: 9}


def test_packet_walk_reports_each_stage() -> None:
    counters: dict = {}
    outcome = process_packet(HANDSHAKE, PEERS, TRANSPORT, SECRET, NOW, counters, POLICY)
    assert outcome["state"] == "accepted"
    assert outcome["stage"] == "emit"
    assert outcome["stages"] == list(STAGES)
    assert outcome["peer"] == KA
    assert outcome["counter"] == 3
    assert outcome["next_counters"] == {KA: 3}
    assert outcome["transport"] == derive_keys(parse_handshake(HANDSHAKE), RESP, SECRET)["transport"]
    assert process_packet(HANDSHAKE, PEERS, TRANSPORT, SECRET, NOW, {}, POLICY) == outcome
    assert counters == {}
    denied = process_packet(
        HANDSHAKE, PEERS, TRANSPORT, SECRET, NOW, {KA: 5}, POLICY
    )
    assert denied["stage"] == "replay"
    assert denied["reason"] == "replayed_counter"
    assert denied["stages"] == ["parse", "handshake", "derive", "replay"]
    assert denied["transport"] == ""
    assert denied["next_counters"] == {KA: 5}
    assert route_lookup(parse_peer_table(PEERS), (10, 1, 2, 3))["peer"] == KB