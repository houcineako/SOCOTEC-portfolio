All IP addresses in this project are placeholder examples for demonstration purposes only

"""
Wireshark PCAP Analyzer
Author: Houcine Akozdem
Description: Parses .pcap files to extract and analyze network traffic.
             Identifies protocols, top talkers, suspicious patterns and DNS queries.
Usage: python3 pcap_analyzer.py --file capture.pcap
Requires: pip install scapy
"""

from scapy.all import rdpcap, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw
import argparse
import collections
import datetime
import json
import os


# ─────────────────────────────────────────────
#  SUSPICIOUS PATTERNS
# ─────────────────────────────────────────────

# Ports that should raise attention during analysis
SUSPICIOUS_PORTS = {
    4444:  "Metasploit default listener",
    1337:  "Common backdoor port",
    31337: "Elite/Back Orifice backdoor",
    6666:  "IRC / botnet C2",
    6667:  "IRC / botnet C2",
    9001:  "Tor relay port",
    8888:  "Common malware C2 port",
}

# Known malicious or suspicious DNS patterns
SUSPICIOUS_DNS_KEYWORDS = [
    "dyndns", "no-ip", "ddns", "hopto", "zapto",
    ".tk", ".ml", ".ga", ".cf",  # Free TLDs often abused
]


# ─────────────────────────────────────────────
#  PARSING
# ─────────────────────────────────────────────

def load_pcap(filepath: str):
    """Load a PCAP file and return packet list."""
    print(f"\n[*] Loading capture file: {filepath}")
    packets = rdpcap(filepath)
    print(f"[+] {len(packets)} packets loaded.\n")
    return packets


def analyze_packets(packets) -> dict:
    """Analyze packets and extract statistics and anomalies."""
    results = {
        "total_packets": len(packets),
        "protocols": collections.Counter(),
        "src_ips": collections.Counter(),
        "dst_ips": collections.Counter(),
        "src_ports": collections.Counter(),
        "dst_ports": collections.Counter(),
        "ip_pairs": collections.Counter(),
        "dns_queries": [],
        "suspicious_findings": [],
        "http_requests": [],
        "icmp_flood_candidates": collections.Counter(),
        "port_scan_candidates": collections.defaultdict(set),
    }

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue

        ip = pkt[IP]
        src = ip.src
        dst = ip.dst

        results["src_ips"][src] += 1
        results["dst_ips"][dst] += 1
        results["ip_pairs"][f"{src} → {dst}"] += 1

        # ── TCP ──────────────────────────────
        if pkt.haslayer(TCP):
            results["protocols"]["TCP"] += 1
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            results["src_ports"][sport] += 1
            results["dst_ports"][dport] += 1

            # Port scan detection: same src → many different dst ports
            results["port_scan_candidates"][src].add(dport)

            # Suspicious port check
            for port in (sport, dport):
                if port in SUSPICIOUS_PORTS:
                    results["suspicious_findings"].append({
                        "type": "Suspicious port",
                        "src": src,
                        "dst": dst,
                        "port": port,
                        "detail": SUSPICIOUS_PORTS[port],
                    })

            # HTTP request extraction
            if dport == 80 and pkt.haslayer(Raw):
                payload = pkt[Raw].load.decode(errors="replace")
                if payload.startswith(("GET ", "POST ", "PUT ", "DELETE ")):
                    lines = payload.split("\r\n")
                    results["http_requests"].append({
                        "src": src,
                        "dst": dst,
                        "request": lines[0],
                        "host": next((l.replace("Host: ", "") for l in lines if l.startswith("Host:")), "N/A"),
                    })

        # ── UDP ──────────────────────────────
        elif pkt.haslayer(UDP):
            results["protocols"]["UDP"] += 1
            results["dst_ports"][pkt[UDP].dport] += 1

        # ── ICMP ─────────────────────────────
        elif pkt.haslayer(ICMP):
            results["protocols"]["ICMP"] += 1
            results["icmp_flood_candidates"][src] += 1

        # ── DNS ──────────────────────────────
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            query = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
            results["dns_queries"].append({"src": src, "query": query})

            # Flag suspicious DNS
            for keyword in SUSPICIOUS_DNS_KEYWORDS:
                if keyword in query.lower():
                    results["suspicious_findings"].append({
                        "type": "Suspicious DNS",
                        "src": src,
                        "query": query,
                        "detail": f"Matches suspicious pattern: '{keyword}'",
                    })
                    break

    # ── Port scan detection ───────────────────
    for src_ip, ports in results["port_scan_candidates"].items():
        if len(ports) > 20:
            results["suspicious_findings"].append({
                "type": "Possible port scan",
                "src": src_ip,
                "detail": f"{len(ports)} different destination ports contacted",
            })

    # ── ICMP flood detection ──────────────────
    for src_ip, count in results["icmp_flood_candidates"].items():
        if count > 100:
            results["suspicious_findings"].append({
                "type": "Possible ICMP flood",
                "src": src_ip,
                "detail": f"{count} ICMP packets sent",
            })

    return results


# ─────────────────────────────────────────────
#  REPORTING
# ─────────────────────────────────────────────

def print_report(results: dict) -> None:
    """Print a structured analysis report."""
    print("=" * 65)
    print("         PCAP TRAFFIC ANALYSIS REPORT")
    print(f"         {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)

    print(f"\n[+] Total packets analyzed : {results['total_packets']}")

    # Protocol breakdown
    print("\n── Protocol Distribution ──────────────────────────")
    for proto, count in results["protocols"].most_common():
        pct = (count / results["total_packets"]) * 100
        bar = "█" * int(pct / 2)
        print(f"  {proto:<8} {count:>6} pkts  {pct:5.1f}%  {bar}")

    # Top talkers
    print("\n── Top 5 Source IPs ────────────────────────────────")
    for ip, count in results["src_ips"].most_common(5):
        print(f"  {ip:<18} {count:>6} packets")

    print("\n── Top 5 Destination IPs ───────────────────────────")
    for ip, count in results["dst_ips"].most_common(5):
        print(f"  {ip:<18} {count:>6} packets")

    print("\n── Top 5 Destination Ports ─────────────────────────")
    for port, count in results["dst_ports"].most_common(5):
        print(f"  Port {port:<8} {count:>6} occurrences")

    # DNS queries
    if results["dns_queries"]:
        unique_queries = list({q["query"] for q in results["dns_queries"]})[:10]
        print(f"\n── DNS Queries (top 10 unique) ─────────────────────")
        for q in unique_queries:
            print(f"  → {q}")

    # HTTP requests
    if results["http_requests"]:
        print(f"\n── HTTP Requests (first 5) ─────────────────────────")
        for r in results["http_requests"][:5]:
            print(f"  {r['src']} → {r['host']}  {r['request']}")

    # Suspicious findings
    print(f"\n── Suspicious Findings ─────────────────────────────")
    if results["suspicious_findings"]:
        for finding in results["suspicious_findings"]:
            print(f"\n  ⚠  [{finding['type'].upper()}]")
            for k, v in finding.items():
                if k != "type":
                    print(f"     {k:<10}: {v}")
    else:
        print("  ✓  No suspicious patterns detected.")

    print(f"\n{'=' * 65}\n")


def export_json(results: dict, output_dir: str) -> str:
    """Export analysis results to JSON."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"pcap_analysis_{timestamp}.json")

    # Convert Counter objects for JSON serialization
    serializable = {
        k: dict(v) if isinstance(v, collections.Counter) else v
        for k, v in results.items()
        if k != "port_scan_candidates"
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(serializable, f, indent=2, ensure_ascii=False)

    print(f"[+] JSON report saved → {filepath}")
    return filepath


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="PCAP Analyzer — Houcine Akozdem",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 pcap_analyzer.py --file capture.pcap
  python3 pcap_analyzer.py --file capture.pcap --output reports/
        """,
    )
    parser.add_argument("--file", required=True, help="Path to .pcap file")
    parser.add_argument("--output", default="reports",
                        help="Output directory (default: reports/)")
    return parser.parse_args()


def main():
    args = parse_args()

    if not os.path.exists(args.file):
        print(f"[!] File not found: {args.file}")
        return

    packets = load_pcap(args.file)
    results = analyze_packets(packets)
    print_report(results)
    export_json(results, args.output)
    print("[✓] Analysis complete.\n")


if __name__ == "__main__":
    main()
