from datetime import datetime
import struct
from scapy.all import sniff, raw, Ether

from packet_parser import parse_ipv4

captured_packets = []


def process_packet(packet):
    """
    Process a captured Ethernet frame.
    Scapy is used only to capture/access raw bytes.
    IPv4, TCP and UDP headers are parsed by our own code.
    """

    raw_data = None
    ip_data = None

    try:
        raw_data = raw(packet)

        if not raw_data:
            return

        # Identify the Ethernet header and locate the network-layer packet
        if Ether in packet:
            ethernet_header_length = 14

            # Handle VLAN tags (802.1Q / 802.1ad)
            ether_type = int.from_bytes(raw_data[12:14], "big")
            offset = ethernet_header_length

            while ether_type in (0x8100, 0x88A8, 0x9100):
                if len(raw_data) < offset + 4:
                    return

                ether_type = int.from_bytes(
                    raw_data[offset + 2:offset + 4], "big"
                )
                offset += 4

            # Only parse IPv4
            if ether_type != 0x0800:
                return

            ip_data = raw_data[offset:]

        else:
            return

        # Parse IPv4, TCP and UDP using our own implementation
        parsed = parse_ipv4(ip_data)

        packet_record = {
            "number": len(captured_packets) + 1,
            "timestamp": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S.%f"
            )[:-3],
            "captured_length": len(raw_data),
            "raw_data": raw_data,
            "ip_data": ip_data,
            "ip": parsed,
            "parse_error": None
        }

        captured_packets.append(packet_record)

        print(
            f"Captured #{packet_record['number']} | "
            f"{parsed['source_ip']} -> {parsed['destination_ip']} | "
            f"{parsed['protocol']} | "
            f"{len(raw_data)} bytes"
        )

    except (ValueError, IndexError, struct.error) as error:
        print(f"Could not parse packet: {error}")

        # Preserve eligible IPv4 packets even when header parsing fails.
        # This keeps one malformed/truncated packet from disappearing silently.
        if raw_data is not None and ip_data is not None:
            packet_record = {
                "number": len(captured_packets) + 1,
                "timestamp": datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S.%f"
                )[:-3],
                "captured_length": len(raw_data),
                "raw_data": raw_data,
                "ip_data": ip_data,
                "ip": None,
                "parse_error": str(error),
            }
            captured_packets.append(packet_record)


def start_capture(packet_count=100, timeout=60, interface=None):
    """
    Capture up to packet_count packets or until timeout seconds pass.

    Only packets successfully parsed as IPv4 are stored.
    """

    print("\nMINI PACKET ANALYZER")
    print("Starting packet capture...")
    print(f"Maximum packets: {packet_count}")
    print(f"Timeout: {timeout} seconds")

    if interface:
        print(f"Interface: {interface}")
    else:
        print("Interface: Scapy default")

    print("Generating traffic by browsing normally is sufficient.")
    print("Press Ctrl+C to stop early.\n")

    try:
        sniff(
            iface=interface,
            prn=process_packet,
            store=False,
            count=packet_count,
            timeout=timeout
            ,filter="ip"  #Comment if you don't want only IP packets
        )

    except PermissionError:
        print("Permission denied. Try running PowerShell as Administrator.")

    except OSError as error:
        print(f"Capture error: {error}")
        print("Check that Npcap is installed and the interface is available.")

    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    print(f"\nCapture complete. Stored {len(captured_packets)} IPv4 packets.")

    return captured_packets


if __name__ == "__main__":
    start_capture(packet_count=50, timeout=30)