"""Public interface for the sec14-wireguard-multipeer exercise."""

from .handshake import (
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

__all__ = [
    "STAGES",
    "build_transcript",
    "check_counter",
    "compute_mac1",
    "derive_keys",
    "parse_handshake",
    "parse_peer_table",
    "parse_transport",
    "process_packet",
    "render_allowed",
    "route_lookup",
    "verify_mac1",
]