# DNS Threat Toolkit

[![Go Version](https://img.shields.io/badge/Go-1.23+-00ADD8?style=flat&logo=go)](https://golang.org/) [![License](https://img.shields.io/badge/License-Educational-orange.svg)](LICENSE) [![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](https://github.com/)

> A comprehensive Go-based toolkit for DNS packet analysis, threat hunting, and covert channel detection.

## Overview

DNS Threat Toolkit consolidates multiple DNS security analysis tools into a single repository, providing threat hunters and security researchers with everything they need to detect DNS-based attacks, covert channels, and data exfiltration attempts.

### Tools Included

| Tool | Description |
|------|-------------|
| **analyzer** | Interactive TUI for deep DNS packet inspection with hex visualization |
| **crafter** | DNS packet generator for testing and research |
| **hunter** | Comprehensive threat detection (TXT abuse, beaconing, subdomain encoding) |
| **plot** | Visualize DNS query patterns over time (A/TXT records) |
| **zflag** | Detect DNS Z-flag abuse for covert channels (DNS Sandwich) |

## Installation

### Prerequisites

- Go 1.23 or higher
- libpcap (Linux/macOS) or Npcap (Windows)

```bash
# Ubuntu/Debian
sudo apt-get install libpcap-dev

# macOS (with Homebrew)
brew install libpcap

# Windows: Install Npcap from https://npcap.com
```

### Build All Tools

```bash
git clone https://github.com/faanross/dns-threat-toolkit.git
cd dns-threat-toolkit
go mod tidy

# Build individual tools
go build -o bin/dns-analyzer ./cmd/analyzer
go build -o bin/dns-crafter ./cmd/crafter
go build -o bin/dns-hunter ./cmd/hunter
go build -o bin/dns-plot ./cmd/plot
go build -o bin/dns-zflag ./cmd/zflag
```

Or build all at once:

```bash
mkdir -p bin
for tool in analyzer crafter hunter plot zflag; do
    go build -o bin/dns-$tool ./cmd/$tool
done
```

---

## Tool Documentation

### 1. DNS Analyzer (TUI)

Interactive terminal UI for deep packet inspection. Examines every field including often-overlooked reserved bits.

```bash
./bin/dns-analyzer -pcap capture.pcap
```

**Features:**
- Navigate packets with arrow keys
- View hex + ASCII dump of raw packets
- Inspect RDATA for signs of covert channels
- Detect unusual Z-bit values (DNS Sandwich indicator)

**Controls:**
- `↑/↓` - Navigate packets
- `Enter` - View packet details
- `Esc` - Back to list
- `q` - Quit

---

### 2. DNS Crafter

Generate custom DNS packets with full control over all fields, including reserved bits.

```bash
./bin/dns-crafter
```

**Features:**
- Craft DNS queries and responses
- Set custom Z-flag values
- Create suspicious TXT records for testing detection
- Manual override of any DNS field

---

### 3. DNS Hunter

Comprehensive threat detection engine. Analyzes PCAP files for multiple DNS abuse techniques.

```bash
# Full analysis (all detection methods)
./bin/dns-hunter full-analysis -p capture.pcap

# Individual analysis modes
./bin/dns-hunter txt-analysis -p capture.pcap
./bin/dns-hunter null-detect -p capture.pcap
./bin/dns-hunter subdomain-encoding -p capture.pcap
./bin/dns-hunter beacon-detect -p capture.pcap

# Live monitoring (requires root/admin)
sudo ./bin/dns-hunter live-monitor
```

**Detection Capabilities:**

| Detection Type | Description |
|---------------|-------------|
| TXT Record Abuse | High entropy, base64/hex encoding, excessive length |
| NULL Records | Type 10 records (extremely rare in legitimate traffic) |
| Subdomain Encoding | Excessive depth, high-entropy labels, base64 in subdomains |
| Beaconing | Consistent time intervals indicating C2 callbacks |

**Flags:**
- `-p, --pcap` - PCAP file to analyze
- `-o, --output` - Output file for results
- `-v, --verbose` - Detailed output
- `-t, --threshold` - Entropy threshold (default: 4.0)

---

### 4. DNS Plot

Visualize DNS query patterns to identify anomalous activity over time.

```bash
./bin/dns-plot -file capture.pcap -ip 192.168.1.50 -domain suspicious.com
```

**Output:**
- `dns_flow.png` - Bar chart showing A vs TXT queries in 10-minute intervals
- `dns_stats.csv` - Hourly statistics for further analysis

**Flags:**
- `-file` - PCAP file path
- `-ip` - Source IP to filter
- `-domain` - Target domain (matches subdomains)
- `-chart` - Output PNG filename (default: dns_flow.png)
- `-csv` - Output CSV filename (default: dns_stats.csv)

**Use Case:** Identify data exfiltration patterns where TXT queries spike during exfil operations while A queries remain steady for C2 check-ins.

---

### 5. DNS Z-Flag Analyzer

Detect covert DNS channels that abuse the reserved Z-flag (should always be zero per RFC 1035).

```bash
./bin/dns-zflag -pcap capture.pcap -ip1 192.168.1.100 -ip2 8.8.8.8
```

**Output:** CSV file with all DNS traffic between the IPs, highlighting non-zero Z-values.

**Flags:**
- `-pcap` - PCAP file path
- `-ip1` - First IP address
- `-ip2` - Second IP address
- `-output` - Output CSV filename
- `-verbose` - Enable detailed logging

**Detection Target:** DNS Sandwich and similar techniques that encode data in reserved protocol bits.

---

## Detection Strategies

### Indicators of DNS-Based Covert Channels

1. **High Entropy in DNS Fields**
   - TXT records with entropy > 4.0 bits/char
   - Subdomain labels with random-looking strings

2. **Unusual Record Types**
   - NULL records (Type 10) - extremely rare in legitimate traffic
   - Excessive TXT queries to single domain

3. **Beaconing Patterns**
   - Regular intervals between queries (low standard deviation)
   - Consistent query patterns regardless of user activity

4. **Protocol Anomalies**
   - Non-zero Z-flag values
   - Unusual RDATA encoding patterns
   - Excessive subdomain depth (> 3 levels)

### Integration with Zeek

These tools complement Zeek-based hunting. Use the output to:
- Identify suspicious domains for Zeek watchlists
- Validate Zeek detections with deep packet analysis
- Generate test traffic for detection rule development

---

## Project Structure

```
dns-threat-toolkit/
├── cmd/
│   ├── analyzer/     # TUI packet inspector
│   ├── crafter/      # Packet generator
│   ├── hunter/       # Threat detection engine
│   ├── plot/         # Query visualization
│   └── zflag/        # Z-flag analyzer
├── internal/
│   ├── analyzer/     # RDATA analysis
│   ├── crafter/      # Packet crafting logic
│   ├── models/       # Shared data structures
│   ├── network/      # Network utilities
│   ├── utils/        # Common helpers
│   └── visualizer/   # Output formatting
├── go.mod
└── README.md
```

---

## Related Research

- [Malware of the Day: TXT Record Abuse in DNS C2](https://www.activecountermeasures.com/malware-of-the-day-txt-record-abuse-in-dns-c2-joker-screenmate/)
- [A Network Threat Hunter's Guide to DNS Records](https://www.activecountermeasures.com/a-network-threat-hunters-guide-to-dns-records/)
- [DNS Packet Inspection for Network Threat Hunters](https://www.activecountermeasures.com/dns-packet-inspection-for-network-threat-hunters/)

---

## Legal Disclaimer

This toolkit is provided for **educational and authorized security testing purposes only**.

- Only analyze traffic from networks you own or have explicit authorization to test
- Do not use these tools for unauthorized surveillance or attacks
- The authors are not responsible for misuse of this software

By using this toolkit, you agree to use it responsibly and in compliance with all applicable laws and regulations.

---

## Contributing

Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Submit a pull request

---

## License

Educational use. See individual tool documentation for specific terms.

---

## Author

**Faan Rossouw** - Security Researcher
- [GitHub](https://github.com/faanross)
- [Active Countermeasures Research](https://www.activecountermeasures.com)
