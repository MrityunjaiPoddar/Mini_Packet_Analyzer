from capture import start_capture, captured_packets
from display import display_summary, display_packet_details
from filters import filter_packets


def get_optional_input(prompt):
    """Return None when the user leaves an input empty."""

    value = input(prompt).strip()
    return value if value else None


def get_positive_int(prompt, default):
    """Read a positive integer, returning default when input is empty."""

    while True:
        value = input(prompt).strip()

        if not value:
            return default

        try:
            number = int(value)
        except ValueError:
            print("Please enter a valid integer.")
            continue

        if number <= 0:
            print("Value must be greater than zero.")
            continue

        return number


def main():
    while True:
        print("MINI PACKET ANALYZER")
        print("1. Start packet capture")
        print("2. View packet summary")
        print("3. Filter packets")
        print("4. Inspect a packet")
        print("5. Exit")

        choice = input("\nEnter your choice: ").strip()

        if choice == "1":
            packet_count = get_positive_int(
                "Maximum packets [Default = 100]: ",
                100
            )

            capture_timeout = get_positive_int(
                "Capture timeout in seconds [Default = 60]: ",
                60
            )

            start_capture(
                packet_count=packet_count,
                timeout=capture_timeout
            )

        elif choice == "2":
            display_summary(captured_packets)

        elif choice == "3":
            if not captured_packets:
                print("Capture some packets first.")
                continue

            print("\nLeave a filter empty to ignore it.")

            protocol = get_optional_input(
                "Protocol (TCP/UDP): "
            )

            source_ip = get_optional_input(
                "Source IP: "
            )

            destination_ip = get_optional_input(
                "Destination IP: "
            )

            source_port_text = get_optional_input(
                "Source port: "
            )

            destination_port_text = get_optional_input(
                "Destination port: "
            )

            try:
                source_port = (
                    int(source_port_text)
                    if source_port_text else None
                )

                destination_port = (
                    int(destination_port_text)
                    if destination_port_text else None
                )

                if protocol and protocol.upper() not in ("TCP", "UDP"):
                    print("Protocol must be TCP or UDP.")
                    continue

                if (
                    source_port is not None
                    and not 0 <= source_port <= 65535
                ):
                    print("Source port must be between 0 and 65535.")
                    continue

                if (
                    destination_port is not None
                    and not 0 <= destination_port <= 65535
                ):
                    print("Destination port must be between 0 and 65535.")
                    continue

                results = filter_packets(
                    captured_packets,
                    protocol=protocol,
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    source_port=source_port,
                    destination_port=destination_port
                )

                print(f"\nMatching packets: {len(results)}")
                display_summary(results)

            except ValueError:
                print("Ports must be valid integers.")

        elif choice == "4":
            if not captured_packets:
                print("Capture some packets first.")
                continue

            display_summary(captured_packets)

            try:
                number = int(
                    input("\nEnter packet number to inspect: ")
                )

                packet = next(
                    (
                        p for p in captured_packets
                        if p["number"] == number
                    ),
                    None
                )

                if packet:
                    display_packet_details(packet)
                else:
                    print("Packet number not found.")

            except ValueError:
                print("Enter a valid packet number.")

        elif choice == "5":
            print("Exiting Mini Packet Analyzer.")
            break

        else:
            print("Invalid choice. Please try again.")


if __name__ == "__main__":
    main()