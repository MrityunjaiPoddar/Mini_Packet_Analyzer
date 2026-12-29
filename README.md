# Mini Packet Analyzer

A command-line network packet analyzer developed using Python and Scapy. The application captures live network traffic, manually parses IPv4, TCP, and UDP headers from raw packet bytes, and provides packet summaries, filtering, and detailed inspection.

## Features

- **Live Packet Capture:** Capture network traffic using Scapy and Npcap.
- **Manual Packet Parsing:** Custom implementation for decoding IPv4, TCP, and UDP headers.
- **Packet Summary:** Display captured packets with source/destination IPs, protocols, ports, and packet lengths.
- **Protocol Filtering:** Filter captured packets based on TCP or UDP.
- **IP Filtering:** Filter packets using source and destination IP addresses.
- **Port Filtering:** Filter packets using source and destination ports.
- **Detailed Packet Inspection:** Inspect individual packets, including header fields and payload information.
- **Automated Setup:** Windows batch script to create a virtual environment, install dependencies, execute tests, and launch the application.

## Tech Stack

- Python
- Scapy
- Struct
- Socket
- Npcap (Windows packet capture)

## Project Structure

```text
mini-packet-analyzer/
│
├── main.py              # Application entry point and CLI menu
├── capture.py           # Packet capture and record management
├── packet_parser.py     # Manual IPv4, TCP and UDP parsing
├── display.py           # Packet summaries and detailed inspection
├── filters.py           # Packet filtering implementation
│
├── test_parser.py       # Packet parsing tests
├── test_filters.py      # Packet filtering tests
│
├── requirements.txt     # Python dependencies
└── run.bat              # Automated setup and execution
```

## Installation & Execution

### Prerequisites

1. Install Python 3.
2. Install Npcap on Windows.
3. Extract or clone this repository.

### Run the application

Double-click `run.bat` or execute:

```bash
run.bat
```

The script automatically:
- Creates a Python virtual environment.
- Installs the required dependencies.
- Executes packet parser tests.
- Executes packet filtering tests.
- Launches the application.

## Application Menu

```text
MINI PACKET ANALYZER

1. Start packet capture
2. View packet summary
3. Filter packets
4. Inspect a packet
5. Exit
```

## Implementation Overview

The application follows a manual packet-decoding approach:

1. Capture network packets using Scapy.
2. Convert captured packets into raw bytes.
3. Extract the Ethernet frame and locate the IPv4 packet.
4. Manually decode the IPv4 header.
5. Identify the transport protocol using the IPv4 protocol field.
6. Manually parse TCP or UDP headers.
7. Store structured packet records for summaries, filtering, and inspection.

Scapy is primarily used for packet capture and raw-byte access. The core IPv4, TCP, and UDP header decoding is implemented manually.

## Testing

The project includes automated tests covering:

- IPv4 header parsing.
- TCP and UDP header parsing.
- IPv4 options and fragmentation.
- Empty payloads.
- Malformed and truncated packets.
- Protocol-based filtering.
- IP address-based filtering.
- Port-based filtering.

## Learning Outcomes

- Understanding Ethernet, IPv4, TCP, and UDP packet structures.
- Working with raw network packet bytes.
- Understanding byte offsets, header lengths, and protocol fields.
- Implementing low-level packet parsing.
- Working with network traffic capture and filtering.
- Developing modular command-line applications in Python.
