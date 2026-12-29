from filters import filter_packets


def sample_packets():
    return [
        {
            "number": 1,
            "ip": {
                "protocol": "TCP",
                "source_ip": "192.168.1.10",
                "destination_ip": "93.184.216.34",
                "transport": {
                    "source_port": 51000,
                    "destination_port": 443,
                },
            },
        },
        {
            "number": 2,
            "ip": {
                "protocol": "UDP",
                "source_ip": "192.168.1.10",
                "destination_ip": "192.168.1.1",
                "transport": {
                    "source_port": 53000,
                    "destination_port": 53,
                },
            },
        },
        {
            "number": 3,
            "ip": None,
            "parse_error": "Invalid IPv4 header",
        },
    ]


def test_filters():
    packets = sample_packets()

    assert [p["number"] for p in filter_packets(
        packets, protocol="tcp"
    )] == [1]

    assert [p["number"] for p in filter_packets(
        packets, source_ip="192.168.1.10"
    )] == [1, 2]

    assert [p["number"] for p in filter_packets(
        packets, destination_ip="192.168.1.1"
    )] == [2]

    assert [p["number"] for p in filter_packets(
        packets, source_port=53000
    )] == [2]

    assert [p["number"] for p in filter_packets(
        packets, destination_port=443
    )] == [1]

    assert [p["number"] for p in filter_packets(
        packets,
        protocol="TCP",
        source_port=51000,
        destination_port=443
    )] == [1]

    assert filter_packets(
        packets,
        protocol="ICMP"
    ) == []

    print("All filter tests passed!")


if __name__ == "__main__":
    test_filters()