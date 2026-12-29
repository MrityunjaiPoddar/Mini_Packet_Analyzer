def filter_packets(
    packets,
    protocol=None,
    source_ip=None,
    destination_ip=None,
    source_port=None,
    destination_port=None
):
    """
    Return packets matching all specified filters.

    Unspecified filters are ignored.
    """

    filtered = []

    for packet in packets:
        ip = packet.get("ip") or {}
        transport = ip.get("transport")

        if protocol:
            if ip.get("protocol", "").upper() != protocol.upper():
                continue

        if source_ip:
            if ip.get("source_ip") != source_ip:
                continue

        if destination_ip:
            if ip.get("destination_ip") != destination_ip:
                continue

        if source_port is not None:
            if not transport:
                continue

            if transport.get("source_port") != source_port:
                continue

        if destination_port is not None:
            if not transport:
                continue

            if transport.get("destination_port") != destination_port:
                continue

        filtered.append(packet)

    return filtered