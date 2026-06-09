#!/usr/bin/env python3
"""
Network Security Scanner
Author: Houcine Akozdem
Description: Automated network scanning tool using Nmap.
             Discovers hosts, open ports, running services and generates a report.
Usage: python3 network_scanner.py --target 192.168.1.0/24
"""

import nmap
import argparse
import csv
import json
import datetime
import os
import sys


# ─────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────

RISKY_PORTS = {
    21:   "FTP – cleartext file transfer, brute-force risk",
    23:   "Telnet – cleartext protocol, should be replaced by SSH",
    25:   "SMTP – mail relay risk if misconfigured",
    80:   "HTTP – unencrypted web traffic",
    135:  "RPC – common attack vector on Windows",
    139:  "NetBIOS – legacy Windows sharing, lateral movement risk",
    445:  "SMB – ransomware vector (EternalBlue/WannaCry)",
    1433: "MSSQL – database exposed directly to network",
    1521: "Oracle DB – database exposed directly to network",
    3306: "MySQL – database exposed directly to network",
    3389: "RDP – brute-force and exploitation risk",
    5900: "VNC – remote desktop without strong auth",
    6379: "Redis – often misconfigured with no auth",
    8080: "HTTP-alt – alternative web port, often less secured",
    27017: "MongoDB – often exposed without authentication",
}


# ─────────────────────────────────────────────
#  SCANNING
# ─────────────────────────────────────────────

def scan_network(target: str, scan_type: str = "basic") -> dict:
    """
    Scan a target (IP, range or CIDR) and return results as a dict.

    scan_type:
        basic    → -sV (service detection)
        stealth  → -sS (SYN scan, requires root)
        full     → -sV -O (service + OS detection, requires root)
    """
    nm = nmap.PortScanner()

    scan_args = {
        "basic":   "-sV --open -T4",
        "stealth": "-sS --open -T4",
        "full":    "-sV -O --open -T4",
    }.get(scan_type, "-sV --open -T4")

    print(f"\n[*] Starting {scan_type} scan on: {target}")
    print(f"[*] Arguments: nmap {scan_args} {target}")
    print("[*] This may take a moment...\n")

    try:
        nm.scan(hosts=target, arguments=scan_args)
    except nmap.PortScannerError as e:
        print(f"[!] Nmap error: {e}")
        print("[!] Try running as root for stealth/full scans.")
        sys.exit(1)

    return nm


# ─────────────────────────────────────────────
#  ANALYSIS
# ─────────────────────────────────────────────

def analyze_results(nm: nmap.PortScanner) -> list:
    """Parse nmap results and flag risky findings."""
    findings = []

    for host in nm.all_hosts():
        host_info = {
            "ip": host,
            "hostname": nm[host].hostname() or "N/A",
            "state": nm[host].state(),
            "ports": [],
            "risks": [],
        }

        for proto in nm[host].all_protocols():
            ports = nm[host][proto].keys()
            for port in sorted(ports):
                port_data = nm[host][proto][port]
                service_name = port_data.get("name", "unknown")
                product = port_data.get("product", "")
                version = port_data.get("version", "")
                state = port_data.get("state", "unknown")

                port_entry = {
                    "port": port,
                    "protocol": proto,
                    "state": state,
                    "service": service_name,
                    "version": f"{product} {version}".strip() or "N/A",
                }
                host_info["ports"].append(port_entry)

                # Flag risky ports
                if port in RISKY_PORTS:
                    risk = {
                        "port": port,
                        "service": service_name,
                        "reason": RISKY_PORTS[port],
                        "severity": _get_severity(port),
                    }
                    host_info["risks"].append(risk)

        findings.append(host_info)

    return findings


def _get_severity(port: int) -> str:
    """Assign severity level based on port number."""
    critical = {23, 445, 3389, 5900}
    high = {21, 135, 139, 1433, 1521, 3306, 6379, 27017}
    medium = {25, 80, 8080}

    if port in critical:
        return "CRITICAL"
    elif port in high:
        return "HIGH"
    elif port in medium:
        return "MEDIUM"
    return "INFO"


# ─────────────────────────────────────────────
#  REPORTING
# ─────────────────────────────────────────────

def print_report(findings: list) -> None:
    """Display a formatted report in the terminal."""
    print("=" * 65)
    print("           NETWORK SECURITY SCAN REPORT")
    print(f"           {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)

    if not findings:
        print("\n[!] No hosts discovered.\n")
        return

    total_hosts = len(findings)
    total_risks = sum(len(h["risks"]) for h in findings)

    print(f"\n[+] Hosts discovered : {total_hosts}")
    print(f"[+] Risk findings    : {total_risks}\n")

    for host in findings:
        print(f"\n{'─' * 50}")
        print(f"  Host     : {host['ip']}  ({host['hostname']})")
        print(f"  Status   : {host['state'].upper()}")
        print(f"  Open ports: {len(host['ports'])}")

        if host["ports"]:
            print(f"\n  {'PORT':<8} {'PROTO':<6} {'STATE':<8} {'SERVICE':<15} {'VERSION'}")
            print(f"  {'─'*7} {'─'*5} {'─'*7} {'─'*14} {'─'*20}")
            for p in host["ports"]:
                print(f"  {p['port']:<8} {p['protocol']:<6} {p['state']:<8} {p['service']:<15} {p['version']}")

        if host["risks"]:
            print(f"\n  ⚠  RISKS IDENTIFIED:")
            for r in host["risks"]:
                sev_label = {
                    "CRITICAL": "[CRITICAL]",
                    "HIGH":     "[HIGH]    ",
                    "MEDIUM":   "[MEDIUM]  ",
                }.get(r["severity"], "[INFO]    ")
                print(f"     {sev_label} Port {r['port']}/{r['service']}")
                print(f"               → {r['reason']}")

    print(f"\n{'=' * 65}\n")


def export_csv(findings: list, output_dir: str) -> str:
    """Export findings to a CSV file."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"scan_report_{timestamp}.csv")

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["IP", "Hostname", "Port", "Protocol", "State",
                         "Service", "Version", "Risk", "Severity", "Reason"])
        for host in findings:
            risk_map = {r["port"]: r for r in host["risks"]}
            if host["ports"]:
                for p in host["ports"]:
                    risk = risk_map.get(p["port"], {})
                    writer.writerow([
                        host["ip"],
                        host["hostname"],
                        p["port"],
                        p["protocol"],
                        p["state"],
                        p["service"],
                        p["version"],
                        "YES" if risk else "NO",
                        risk.get("severity", ""),
                        risk.get("reason", ""),
                    ])
            else:
                writer.writerow([host["ip"], host["hostname"],
                                 "", "", "", "", "", "", "", ""])

    print(f"[+] CSV report saved → {filepath}")
    return filepath


def export_json(findings: list, output_dir: str) -> str:
    """Export findings to a JSON file."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(output_dir, f"scan_report_{timestamp}.json")

    report = {
        "scan_date": datetime.datetime.now().isoformat(),
        "total_hosts": len(findings),
        "total_risks": sum(len(h["risks"]) for h in findings),
        "hosts": findings,
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"[+] JSON report saved → {filepath}")
    return filepath


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="Network Security Scanner — Houcine Akozdem",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 network_scanner.py --target 192.168.1.0/24
  python3 network_scanner.py --target 192.168.1.1 --type full
  python3 network_scanner.py --target 10.0.0.0/24 --output reports/
        """,
    )
    parser.add_argument("--target", required=True,
                        help="Target IP, range or CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument("--type", choices=["basic", "stealth", "full"],
                        default="basic", help="Scan type (default: basic)")
    parser.add_argument("--output", default="reports",
                        help="Output directory for reports (default: reports/)")
    parser.add_argument("--format", choices=["csv", "json", "both"],
                        default="both", help="Export format (default: both)")
    return parser.parse_args()


def main():
    args = parse_args()

    # Run scan
    nm = scan_network(args.target, args.type)

    # Analyse
    findings = analyze_results(nm)

    # Terminal report
    print_report(findings)

    # Export
    if args.format in ("csv", "both"):
        export_csv(findings, args.output)
    if args.format in ("json", "both"):
        export_json(findings, args.output)

    print("\n[✓] Scan complete.\n")


if __name__ == "__main__":
    main()
