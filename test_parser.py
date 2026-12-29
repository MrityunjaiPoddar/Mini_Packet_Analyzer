import struct

from packet_parser import parse_ipv4


def build_ipv4_packet(
    protocol,
    transport_header,
    payload=b"",
    flags_fragment=0,
    options=b""
):
    """Construct an IPv4 packet for deterministic parser tests."""

    if len(options) % 4 != 0:
        raise ValueError("IPv4 options must be a multiple of 4 bytes")

    ip_header_length = 20 + len(options)
    ihl_words = ip_header_length // 4
    total_length = ip_header_length + len(transport_header) + len(payload)

    version_ihl = (4 << 4) | ihl_words
    identification = 1
    ttl = 64
    checksum = 0x1234
    source_ip = bytes([192, 168, 1, 10])
    destination_ip = bytes([192, 168, 1, 20])

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        0,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        checksum,
        source_ip,
        destination_ip
    )

    return ip_header + options + transport_header + payload


def build_tcp_header(payload_length=0, flags=0x18):
    """Build a standard 20-byte TCP header."""

    return struct.pack(
        "!HHIIHHHH",
        49152,
        8080,
        105482,
        208713,
        (5 << 12) | flags,
        65535,
        0x2F81,
        0
    )


def test_tcp():
    payload = b"HELLO SERVER"
    packet = build_ipv4_packet(6, build_tcp_header(), payload)
    result = parse_ipv4(packet)

    assert result["version"] == 4
    assert result["header_length"] == 20
    assert result["total_length"] == len(packet)
    assert result["ttl"] == 64
    assert result["protocol"] == "TCP"
    assert result["checksum"] == 0x1234
    assert result["source_ip"] == "192.168.1.10"
    assert result["destination_ip"] == "192.168.1.20"

    tcp = result["transport"]
    assert tcp["source_port"] == 49152
    assert tcp["destination_port"] == 8080
    assert tcp["sequence_number"] == 105482
    assert tcp["acknowledgment_number"] == 208713
    assert tcp["header_length"] == 20
    assert tcp["flags"] == ["ACK", "PSH"]
    assert tcp["window_size"] == 65535
    assert tcp["checksum"] == 0x2F81
    assert tcp["payload_length"] == len(payload)
    assert result["payload"] == payload

    print("TCP test passed")


def test_udp():
    payload = b"TEST"
    udp_length = 8 + len(payload)

    udp_header = struct.pack(
        "!HHHH",
        53000,
        53,
        udp_length,
        0x4567
    )

    result = parse_ipv4(
        build_ipv4_packet(17, udp_header, payload)
    )

    assert result["protocol"] == "UDP"

    udp = result["transport"]
    assert udp["source_port"] == 53000
    assert udp["destination_port"] == 53
    assert udp["length"] == 12
    assert udp["checksum"] == 0x4567
    assert udp["payload_length"] == len(payload)
    assert result["payload"] == payload

    print("UDP test passed")


def test_empty_payloads():
    tcp_header = build_tcp_header(flags=0x10)
    tcp_result = parse_ipv4(
        build_ipv4_packet(6, tcp_header)
    )

    assert tcp_result["payload"] == b""
    assert tcp_result["transport"]["payload_length"] == 0

    udp_header = struct.pack(
        "!HHHH",
        53000,
        53,
        8,
        0x4567
    )

    udp_result = parse_ipv4(
        build_ipv4_packet(17, udp_header)
    )

    assert udp_result["payload"] == b""
    assert udp_result["transport"]["payload_length"] == 0

    print("Empty payload tests passed")


def test_ipv4_options():
    tcp_header = build_tcp_header()
    options = b"\x01\x01\x01\x01"

    result = parse_ipv4(
        build_ipv4_packet(6, tcp_header, options=options)
    )

    assert result["header_length"] == 24
    assert result["transport"]["source_port"] == 49152

    print("IPv4 options test passed")


def test_ipv4_fragments():
    # A non-initial fragment does not begin with a TCP header.
    fragment_data = b"fragment-data"

    non_initial = build_ipv4_packet(
        6,
        b"",
        fragment_data,
        flags_fragment=1
    )

    result = parse_ipv4(non_initial)

    assert result["transport"] is None
    assert result["payload"] == fragment_data
    assert "Non-initial IPv4 fragment" in result["note"]

    # The first UDP fragment may not contain the entire datagram.
    udp_header = struct.pack(
        "!HHHH",
        53000,
        53,
        100,
        0x4567
    )

    first_fragment = build_ipv4_packet(
        17,
        udp_header,
        b"12345678",
        flags_fragment=0x2000
    )

    result = parse_ipv4(first_fragment)

    assert result["transport"]["length"] == 100
    assert result["payload"] == b"12345678"
    assert "Initial IPv4 fragment" in result["note"]

    print("IPv4 fragment tests passed")


def test_malformed_packet():
    tcp_packet = build_ipv4_packet(
        6,
        build_tcp_header()
    )

    try:
        parse_ipv4(tcp_packet[:-1])
    except ValueError:
        pass
    else:
        raise AssertionError(
            "Truncated IPv4 packet should raise ValueError"
        )

    print("Malformed packet test passed")


if __name__ == "__main__":
    test_tcp()
    test_udp()
    test_empty_payloads()
    test_ipv4_options()
    test_ipv4_fragments()
    test_malformed_packet()

    print("All parser tests passed!")