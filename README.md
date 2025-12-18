# C-Shark 🦈

A terminal-based network packet sniffer built in C using libpcap. Captures, analyzes, and displays network traffic with colorful layer-by-layer dissection.

![C](https://img.shields.io/badge/C-00599C?style=flat&logo=c&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat&logo=linux&logoColor=black)
![libpcap](https://img.shields.io/badge/libpcap-Network-green)

## Features

### Interface Discovery
- Automatic detection of all network interfaces via `pcap_findalldevs()`
- Interactive interface selection menu
- Supports both physical and virtual interfaces

### Packet Capture
- Real-time packet capture using libpcap
- Configurable BPF filters for targeted sniffing
- Up to 10,000 packets per session
- Graceful interrupt handling with Ctrl+C

### Protocol Dissection
Full layer-by-layer analysis:

| Layer | Protocols |
|-------|-----------|
| Layer 2 | Ethernet II (MAC addresses, EtherType) |
| Layer 3 | IPv4, IPv6, ARP |
| Layer 4 | TCP (flags, seq/ack), UDP |
| Layer 7 | HTTP, HTTPS, DNS detection |

### Filtering Options
```
[1] HTTP      (tcp port 80)
[2] HTTPS     (tcp port 443)
[3] DNS       (udp port 53)
[4] ARP
[5] TCP       (all)
[6] UDP       (all)
```

### Session Management
- In-memory packet storage for post-capture analysis
- Session summary with packet overview
- Detailed inspection of any captured packet
- Complete hex dump with ASCII representation

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                     C-Shark                              │
├──────────────────────────────────────────────────────────┤
│  main.c          Entry point, menu loop, signal handling │
│  sniffer.c       Capture engine, session management      │
│  logs.c          Protocol parsing, display formatting    │
│  cshark.h        Data structures, constants              │
│  logs.h          UI function declarations                │
└──────────────────────────────────────────────────────────┘
                           │
                           ▼
              ┌────────────────────────┐
              │       libpcap          │
              │  (packet capture lib)  │
              └────────────────────────┘
```

## Data Structures

### PacketInfo
```c
typedef struct {
    uint32_t packet_id;       // Sequential packet number
    struct timespec timestamp; // Capture timestamp
    uint32_t caplen;          // Captured length
    uint8_t data[SNAP_LEN];   // Raw packet data (65535 bytes max)
} PacketInfo;
```

### PacketSession
```c
typedef struct {
    PacketInfo packets[MAX_PACKETS];  // Packet storage array
    uint32_t count;                   // Current packet count
} PacketSession;
```

## Build

```bash
# Install libpcap development headers
sudo apt install libpcap-dev    # Debian/Ubuntu
sudo dnf install libpcap-devel  # Fedora/RHEL

# Build
make

# Clean
make clean
```

## Usage

**Requires root privileges for raw socket access:**

```bash
sudo ./cshark
```

### Main Menu
```
╔══════════════════════════════════════════════════════════════════════╗
║   ██████╗███████╗██╗  ██╗ █████╗ ██████╗ ██╗  ██╗                    ║
║  ██╔════╝██╔════╝██║  ██║██╔══██╗██╔══██╗██║ ██╔╝                    ║
║  ██║     ███████╗███████║███████║██████╔╝█████╔╝                     ║
║  ██║     ╚════██║██╔══██║██╔══██║██╔══██╗██╔═██╗                     ║
║  ╚██████╗███████║██║  ██║██║  ██║██║  ██║██║  ██╗                    ║
║   ╚═════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝                    ║
╚══════════════════════════════════════════════════════════════════════╝

[1] Start Capture
[2] Inspect Session
[3] Clear Session
[0] Exit
```

### Capture Flow
1. Select network interface from discovered list
2. Choose filter (HTTP, DNS, ARP, etc) or capture all
3. Packets display in real-time with summary info
4. Press Ctrl+C to stop capture
5. Inspect captured packets with detailed analysis

### Packet Detail View
```
═══════════════════════════════════════════════════════════════════════
      C-SHARK DETAILED PACKET ANALYSIS - Packet #1
═══════════════════════════════════════════════════════════════════════

[PACKET SUMMARY]
  Packet ID      : 1
  Timestamp      : 14:23:45.123456
  Captured Length: 74 bytes

[COMPLETE FRAME HEX DUMP]
  0000  ff ff ff ff ff ff 00 11 22 33 44 55 08 06 00 01  ........"3DU....
  0010  08 00 06 04 00 01 00 11 22 33 44 55 c0 a8 01 64  ........"3DU...d
  ...

[LAYER-BY-LAYER ANALYSIS]
● ETHERNET II FRAME (Layer 2)
  Destination MAC: ff:ff:ff:ff:ff:ff
  Source MAC     : 00:11:22:33:44:55
  EtherType      : 0x0806 (ARP)

● ARP PACKET (Layer 3)
  Hardware Type  : 1 (Ethernet)
  Protocol Type  : 0x0800 (IPv4)
  Operation      : 1 (Request)
  Sender MAC     : 00:11:22:33:44:55
  Sender IP      : 192.168.1.100
  ...
```

## Protocol Support

### Ethernet (Layer 2)
- Source/Destination MAC addresses
- EtherType identification (IPv4/IPv6/ARP)

### IPv4 (Layer 3)
- Version, IHL, Total Length
- Identification, Flags (DF/MF), Fragment Offset
- TTL, Protocol, Header Checksum
- Source/Destination IP

### IPv6 (Layer 3)
- Version, Traffic Class, Flow Label
- Payload Length, Next Header, Hop Limit
- Source/Destination IPv6 addresses

### ARP (Layer 3)
- Hardware/Protocol Type and Length
- Operation (Request/Reply)
- Sender/Target MAC and IP

### TCP (Layer 4)
- Source/Destination Ports with service names
- Sequence/Acknowledgment Numbers
- Flags (SYN, ACK, FIN, RST, PSH, URG)
- Window Size, Checksum, Urgent Pointer

### UDP (Layer 4)
- Source/Destination Ports
- Length, Checksum

### Application Layer
- HTTP (port 80) detection
- HTTPS/TLS (port 443) detection
- DNS (port 53) detection
- Payload hex dump

## Signal Handling

| Signal | Behavior |
|--------|----------|
| SIGINT (Ctrl+C) | Stop active capture, return to menu |
| EOF (Ctrl+D) | Clean exit from program |

## File Structure

```
C-Shark/
├── main.c       # Entry point and main menu loop
├── sniffer.c    # Packet capture and session management
├── sniffer.h    # Sniffer function declarations
├── logs.c       # Protocol parsing and display
├── logs.h       # Display function declarations
├── cshark.h     # Shared data structures and constants
├── Makefile     # Build configuration
└── README.md
```

## Limitations

- Maximum 10,000 packets per session
- Requires root/sudo for packet capture
- Linux only (uses Linux-specific headers)
- No packet injection capability
- No PCAP file export

## Dependencies

- **libpcap**: Packet capture library
- **Standard C**: POSIX-compliant C11
- **Linux headers**: netinet/*, arpa/*, net/*

## License

MIT License
