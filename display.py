def display_summary(packets):
    """Display a summary table of captured packets."""

    if not packets:
        print("\nNo packets to display.")
        return

    print("PACKET SUMMARY")

    header = (
        f"{'No.':<5}"
        f"{'Source IP':<20}"
        f"{'Destination IP':<20}"
        f"{'Protocol':<12}"
        f"{'Src Port':<12}"
        f"{'Dst Port':<12}"
        f"{'Length':<10}"
    )

    print(header)

    for packet in packets:
        ip = packet.get("ip") or {}

        transport = ip.get("transport")
        protocol = ip.get("protocol", "UNKNOWN")

        source_port = (
            str(transport["source_port"])
            if transport else "-"
        )

        destination_port = (
            str(transport["destination_port"])
            if transport else "-"
        )

        print(
            f"{packet['number']:<5}"
            f"{ip.get('source_ip', '-'):<20}"
            f"{ip.get('destination_ip', '-'):<20}"
            f"{protocol:<12}"
            f"{source_port:<12}"
            f"{destination_port:<12}"
            f"{packet['captured_length']:<10}"
        )


def display_packet_details(packet):
    """Display detailed information for one captured packet."""

    ip = packet.get("ip") or {}
    transport = ip.get("transport")
    payload = ip.get("payload", b"")

    print("\n" + "=" * 60)
    print(f"PACKET #{packet['number']}")
    print(f"Timestamp: {packet['timestamp']}")
    print(f"Captured Length: {packet['captured_length']} bytes")
    print("=" * 60)

    if packet.get("parse_error"):
        print("\nParsing failed.")
        print("Reason:", packet["parse_error"])
        print("Raw packet is preserved for debugging.")
        return

    if ip.get("note"):
        print("\nNote:", ip["note"])

    print("\nIP HEADER")
    print("-" * 40)

    fields = [
        ("Version", ip.get("version")),
        ("Header Length", ip.get("header_length")),
        ("Total Length", ip.get("total_length")),
        ("TTL", ip.get("ttl")),
        ("Protocol", ip.get("protocol")),
        ("Header Checksum", ip.get("checksum")),
        ("Source IP", ip.get("source_ip")),
        ("Destination IP", ip.get("destination_ip")),
    ]

    for name, value in fields:
        if name == "Header Checksum" and value is not None:
            value = f"0x{value:04X}"

        if name == "Header Length" and value is not None:
            value = f"{value} bytes"

        print(f"{name:<22}: {value}")

    if transport:
        protocol = ip.get("protocol")

        print(f"\n{protocol} HEADER")
        print("-" * 40)

        if protocol == "TCP":
            print(f"{'Source Port':<22}: {transport['source_port']}")
            print(
                f"{'Destination Port':<22}: "
                f"{transport['destination_port']}"
            )
            print(
                f"{'Sequence Number':<22}: "
                f"{transport['sequence_number']}"
            )
            print(
                f"{'Acknowledgment Number':<22}: "
                f"{transport['acknowledgment_number']}"
            )
            print(
                f"{'Header Length':<22}: "
                f"{transport['header_length']} bytes"
            )
            print(
                f"{'Flags':<22}: "
                f"{', '.join(transport['flags']) or 'None'}"
            )
            print(
                f"{'Window Size':<22}: "
                f"{transport['window_size']}"
            )
            print(
                f"{'Checksum':<22}: "
                f"0x{transport['checksum']:04X}"
            )

        elif protocol == "UDP":
            print(f"{'Source Port':<22}: {transport['source_port']}")
            print(
                f"{'Destination Port':<22}: "
                f"{transport['destination_port']}"
            )
            print(
                f"{'UDP Length':<22}: {transport['length']} bytes"
            )
            print(
                f"{'Checksum':<22}: "
                f"0x{transport['checksum']:04X}"
            )

        print(f"{'Payload Length':<22}: {len(payload)} bytes")

    else:
        print("\nNo TCP/UDP header available for this packet.")

    payload_title = (
        "IP FRAGMENT DATA"
        if ip.get("fragment_offset", 0) != 0
        else "PAYLOAD"
    )

    print(f"\n{payload_title}")
    print("-" * 40)

    print(f"Payload Length: {len(payload)} bytes")

    if payload:
        print("\nHex:")
        print(payload.hex(" ").upper())

        print("\nText:")
        print(payload.decode("utf-8", errors="replace"))
    else:
        print("Empty payload.")

    print("=" * 60)