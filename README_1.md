# Network Security Toolkit

A practical set of Python tools for **network discovery**, **vulnerability identification**, and **traffic analysis** — built as part of my cybersecurity learning journey.

These tools were developed and used during hands-on network security work involving infrastructure auditing, traffic analysis with Wireshark, and automated reporting.

---

## Tools

### 1. `network_scanner.py` — Automated Network Scanner

Scans a network range, detects open ports and running services, flags risky configurations, and generates CSV/JSON reports.

**Features:**
- Host discovery across IP ranges and CIDR blocks
- Service and version detection (via Nmap)
- Automatic risk flagging (Telnet, SMB, RDP, FTP, exposed databases...)
- Severity scoring: CRITICAL / HIGH / MEDIUM
- Export to CSV and JSON

**Usage:**
```bash
# Basic scan on a subnet
python3 network_scanner.py --target 192.168.1.0/24

# Full scan with OS detection (requires root)
sudo python3 network_scanner.py --target 192.168.1.1 --type full

# Save report to a specific folder
python3 network_scanner.py --target 10.0.0.0/24 --output reports/
```

**Example output:**
```
══════════════════════════════════════════════════════════════
           NETWORK SECURITY SCAN REPORT
           2026-05-15 14:32:01
══════════════════════════════════════════════════════════════

[+] Hosts discovered : 12
[+] Risk findings    : 3

──────────────────────────────────────────────────
  Host     : 192.168.1.105  (workstation-05)
  Status   : UP
  Open ports: 4

  PORT     PROTO  STATE    SERVICE         VERSION
  ─────── ─────── ──────── ─────────────── ────────────────
  22       tcp    open     ssh             OpenSSH 8.2
  80       tcp    open     http            Apache 2.4.41
  445      tcp    open     microsoft-ds    Windows SMB
  3389     tcp    open     ms-wbt-server   RDP

  ⚠  RISKS IDENTIFIED:
     [CRITICAL]  Port 445/microsoft-ds
                 → SMB – ransomware vector (EternalBlue/WannaCry)
     [CRITICAL]  Port 3389/ms-wbt-server
                 → RDP – brute-force and exploitation risk
```

---

### 2. `pcap_analyzer.py` — PCAP Traffic Analyzer

Parses Wireshark `.pcap` captures to extract traffic statistics, identify top talkers, detect suspicious patterns, and surface anomalies.

**Features:**
- Protocol distribution (TCP / UDP / ICMP)
- Top source and destination IPs
- DNS query extraction and suspicious domain flagging
- HTTP request extraction (method, host, path)
- Port scan detection (single host contacting 20+ ports)
- ICMP flood detection
- Suspicious port detection (Metasploit, backdoors, C2...)
- Export to JSON

**Usage:**
```bash
# Analyze a capture file
python3 pcap_analyzer.py --file capture.pcap

# Save output to a specific folder
python3 pcap_analyzer.py --file capture.pcap --output reports/
```

**Example output:**
```
── Protocol Distribution ──────────────────────────────
  TCP       3241 pkts   72.3%  ████████████████████████████████████
  UDP        891 pkts   19.9%  █████████
  ICMP       350 pkts    7.8%  ███

── Top 5 Source IPs ────────────────────────────────────
  192.168.1.42        1205 packets
  192.168.1.1          873 packets

── Suspicious Findings ──────────────────────────────────

  ⚠  [POSSIBLE PORT SCAN]
     src       : 192.168.1.42
     detail    : 47 different destination ports contacted

  ⚠  [SUSPICIOUS DNS]
     src       : 192.168.1.77
     query     : update.hopto.org
     detail    : Matches suspicious pattern: 'hopto'
```

---

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/network-security-toolkit.git
cd network-security-toolkit

# Install dependencies
pip install -r requirements.txt

# Make sure Nmap is installed on your system
# Linux:
sudo apt install nmap

# macOS:
brew install nmap
```

---

## Requirements

| Requirement | Version |
|-------------|---------|
| Python      | 3.8+    |
| Nmap        | 7.0+    |
| python-nmap | 0.7.1+  |
| scapy       | 2.5.0+  |

> **Note:** Stealth and full scans (`--type stealth` or `--type full`) require root/administrator privileges.

---

## Project Structure

```
network-security-toolkit/
├── network_scanner.py     # Nmap-based host and port scanner
├── pcap_analyzer.py       # Wireshark PCAP traffic analyzer
├── requirements.txt       # Python dependencies
└── reports/               # Auto-generated scan reports (CSV/JSON)
```

---

## Skills Demonstrated

- Network scanning and enumeration with **Nmap**
- Traffic analysis with **Scapy** (Wireshark captures)
- Risk identification: open ports, exposed services, misconfigurations
- Anomaly detection: port scans, ICMP floods, suspicious DNS
- Automated reporting (CSV, JSON)
- Python scripting for security automation

---

## Legal Notice

> These tools are intended for **authorized use only** on networks you own or have explicit permission to test.
> Unauthorized scanning or packet analysis is illegal and unethical.
> The author assumes no responsibility for misuse.

---

## Author

**Houcine Akozdem** — Network & Cybersecurity Engineer  
[LinkedIn](https://www.linkedin.com/in/el-houcine-akozdem-677452214) | [GitHub](https://github.com/yourusername)
