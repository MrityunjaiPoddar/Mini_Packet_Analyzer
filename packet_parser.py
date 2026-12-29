import socket
import struct


def parse_ipv4(raw_data):
    """
    Parse an IPv4 packet from raw bytes.

    TCP and UDP headers are parsed manually.
    No automatic protocol decoding is used.
    """

    if len(raw_data) < 20:
        raise ValueError("Packet too short for IPv4 header")

    # First byte: version (4 bits) + IHL (4 bits)
    version_ihl = raw_data[0]
    version = version_ihl >> 4
    ihl = version_ihl & 0x0F

    ip_header_length = ihl * 4

    if version != 4:
        raise ValueError("Not an IPv4 packet")

    if ip_header_length < 20:
        raise ValueError("Invalid IPv4 header length")

    if len(raw_data) < ip_header_length:
        raise ValueError("Truncated IPv4 header")

    # Extract IPv4 total length
    total_length = struct.unpack("!H", raw_data[2:4])[0]

    if total_length < ip_header_length:
        raise ValueError("IPv4 total length is smaller than its header")

    if total_length > len(raw_data):
        raise ValueError("Truncated IPv4 packet")

    # Extract other required fields
    identification = struct.unpack("!H", raw_data[4:6])[0]
    flags_fragment = struct.unpack("!H", raw_data[6:8])[0]

    ttl = raw_data[8]
    protocol_number = raw_data[9]

    checksum = struct.unpack("!H", raw_data[10:12])[0]

    source_ip = socket.inet_ntoa(raw_data[12:16])
    destination_ip = socket.inet_ntoa(raw_data[16:20])

    # Fragmentation fields
    reserved_flag = (flags_fragment >> 15) & 1
    dont_fragment = (flags_fragment >> 14) & 1
    more_fragments = (flags_fragment >> 13) & 1
    fragment_offset = flags_fragment & 0x1FFF

    if reserved_flag:
        raise ValueError("IPv4 reserved flag is set")

    protocol_map = {
        1: "ICMP",
        2: "IGMP",
        6: "TCP",
        17: "UDP"
    }

    protocol = protocol_map.get(
        protocol_number,
        f"OTHER ({protocol_number})"
    )

    ip_info = {
        "version": version,
        "header_length": ip_header_length,
        "total_length": total_length,
        "ttl": ttl,
        "protocol_number": protocol_number,
        "protocol": protocol,
        "checksum": checksum,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "identification": identification,
        "dont_fragment": bool(dont_fragment),
        "more_fragments": bool(more_fragments),
        "fragment_offset": fragment_offset,
        "transport": None,
        "payload": b""
    }

    # Only parse the bytes within the IPv4 total length.
    ip_packet = raw_data[:total_length]
    ip_payload = ip_packet[ip_header_length:]

    # Non-initial fragments do not start with TCP/UDP headers.
    if fragment_offset != 0:
        ip_info["payload"] = ip_payload
        ip_info["note"] = (
            "Non-initial IPv4 fragment; "
            "transport header is not available in this fragment"
        )
        return ip_info

    if protocol_number == 6:
        transport_info, payload = parse_tcp(ip_payload)

    elif protocol_number == 17:
        # The first fragment may contain only part of the original UDP
        # datagram. Its UDP Length field describes the complete datagram,
        # so allow the available fragment data to be shorter when MF is set.
        transport_info, payload = parse_udp(
            ip_payload,
            allow_incomplete=bool(more_fragments)
        )

    else:
        # Other protocols are not interpreted as TCP/UDP.
        ip_info["payload"] = ip_payload
        return ip_info

    ip_info["transport"] = transport_info
    ip_info["payload"] = payload

    if more_fragments:
        ip_info["note"] = (
            "Initial IPv4 fragment; transport payload may be incomplete"
        )

    return ip_info


def parse_tcp(data):
    """Parse a TCP header from raw bytes."""

    if len(data) < 20:
        raise ValueError("Packet too short for TCP header")

    source_port, destination_port = struct.unpack("!HH", data[:4])

    sequence_number = struct.unpack("!I", data[4:8])[0]
    acknowledgment_number = struct.unpack("!I", data[8:12])[0]

    # Data offset is the upper 4 bits of byte 12.
    data_offset = data[12] >> 4
    tcp_header_length = data_offset * 4

    if tcp_header_length < 20:
        raise ValueError("Invalid TCP header length")

    if tcp_header_length > len(data):
        raise ValueError("Truncated TCP header")

    # Extract the 9 TCP control bits, including NS.
    flags_value = ((data[12] & 0x01) << 8) | data[13]

    flag_names = {
        0x100: "NS",
        0x080: "CWR",
        0x040: "ECE",
        0x020: "URG",
        0x010: "ACK",
        0x008: "PSH",
        0x004: "RST",
        0x002: "SYN",
        0x001: "FIN"
    }

    flags = [
        name for bit, name in flag_names.items()
        if flags_value & bit
    ]

    window_size = struct.unpack("!H", data[14:16])[0]
    checksum = struct.unpack("!H", data[16:18])[0]

    # TCP options, if present, are included in header_length.
    payload = data[tcp_header_length:]

    tcp_info = {
        "source_port": source_port,
        "destination_port": destination_port,
        "sequence_number": sequence_number,
        "acknowledgment_number": acknowledgment_number,
        "header_length": tcp_header_length,
        "flags": flags,
        "window_size": window_size,
        "checksum": checksum,
        "payload_length": len(payload)
    }

    return tcp_info, payload


def parse_udp(data, allow_incomplete=False):
    """Parse a UDP header from raw bytes.

    allow_incomplete is used only for the first IPv4 fragment, where the UDP
    Length field can describe the complete datagram while this fragment holds
    only part of its payload.
    """

    if len(data) < 8:
        raise ValueError("Packet too short for UDP header")

    source_port, destination_port, udp_length, checksum = (
        struct.unpack("!HHHH", data[:8])
    )

    if udp_length < 8:
        raise ValueError("Invalid UDP length: smaller than 8 bytes")

    if udp_length > len(data):
        if not allow_incomplete:
            raise ValueError("Truncated UDP datagram")

        # This is only the payload present in the current IPv4 fragment.
        payload = data[8:]
    else:
        payload = data[8:udp_length]

    udp_info = {
        "source_port": source_port,
        "destination_port": destination_port,
        "length": udp_length,
        "checksum": checksum,
        "payload_length": len(payload)
    }

    return udp_info, payload