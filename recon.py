#!/usr/bin/env python3
"""
recon.py — Lightweight Network Reconnaissance Tool
────────────────────────────────────────────────────
Scans a target host for open ports, grabs service banners,
performs reverse DNS lookup, and prints a clean threat report.

Usage:
    python recon.py <target>                  # default top 20 ports
    python recon.py <target> --ports 1-1024   # port range
    python recon.py <target> --ports 22,80,443,3306  # specific ports
    python recon.py <target> --timeout 0.5    # faster (less accurate)

Examples:
    python recon.py scanme.nmap.org
    python recon.py 93.184.216.34 --ports 1-500
    python recon.py example.com --ports 22,80,443,8080,3306

⚠  Only scan hosts you own or have permission to scan.
"""

import socket
import sys
import argparse
import concurrent.futures
from datetime import datetime

# ─── ANSI Colors ──────────────────────────────────────────────
R  = "\033[91m"   # red
G  = "\033[92m"   # green
Y  = "\033[93m"   # yellow
B  = "\033[94m"   # blue
C  = "\033[96m"   # cyan
W  = "\033[97m"   # white
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

# ─── Well-known port → service name ───────────────────────────
SERVICES = {
    21: "FTP",          22: "SSH",          23: "Telnet",
    25: "SMTP",         53: "DNS",          80: "HTTP",
    110: "POP3",        143: "IMAP",        443: "HTTPS",
    445: "SMB",         993: "IMAPS",       995: "POP3S",
    1433: "MSSQL",      1521: "Oracle DB",  3306: "MySQL",
    3389: "RDP",        5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis",      8080: "HTTP-Alt",   8443: "HTTPS-Alt",
    27017: "MongoDB",   6667: "IRC",        111: "RPC",
    2049: "NFS",        161: "SNMP",        389: "LDAP",
}

# Ports that are interesting from a security perspective
RISKY_PORTS = {23, 21, 445, 3389, 5900, 6379, 27017, 161, 111, 2049, 23}

# Default top ports to scan if no range given
DEFAULT_PORTS = [21,22,23,25,53,80,110,135,139,143,443,
                 445,993,995,1433,3306,3389,5432,5900,8080]


# ─── Core Functions ────────────────────────────────────────────

def resolve_target(target: str) -> tuple[str, str]:
    """Resolve hostname → IP and attempt reverse DNS."""
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"\n{R}[ERROR]{RESET} Could not resolve '{target}'. Check the hostname.\n")
        sys.exit(1)

    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except socket.herror:
        hostname = "N/A"

    return ip, hostname


def grab_banner(ip: str, port: int, timeout: float) -> str:
    """
    Try to grab a service banner by connecting and reading
    the first response bytes. Many services announce themselves
    (SSH, FTP, SMTP) — this is called banner grabbing.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            # Send an HTTP GET for web ports, blank line for others
            if port in (80, 8080, 8443):
                s.send(b"GET / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
            elif port == 443:
                return "TLS/SSL (use openssl s_client for details)"
            else:
                s.send(b"\r\n")
            banner = s.recv(256).decode("utf-8", errors="ignore").strip()
            # Take only the first line
            banner = banner.split("\n")[0].strip()
            return banner[:80] if banner else ""
    except Exception:
        return ""


def scan_port(ip: str, port: int, timeout: float) -> dict | None:
    """
    Attempt TCP connection to a single port.
    Returns result dict if open, None if closed/filtered.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = SERVICES.get(port, "unknown")
                banner  = grab_banner(ip, port, timeout)
                return {
                    "port":    port,
                    "service": service,
                    "banner":  banner,
                    "risky":   port in RISKY_PORTS,
                }
    except Exception:
        pass
    return None


def parse_ports(port_arg: str) -> list[int]:
    """Parse '1-1024' or '22,80,443' into a list of ints."""
    ports = []
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


# ─── Output ────────────────────────────────────────────────────

def print_banner():
    print(f"""
{C}{BOLD}
  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
{RESET}{DIM}  Lightweight Network Reconnaissance Tool{RESET}
""")


def print_report(target: str, ip: str, hostname: str,
                 open_ports: list[dict], total_scanned: int,
                 elapsed: float):

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    width = 62

    print(f"{C}{'─'*width}{RESET}")
    print(f"{BOLD}{W}  RECON REPORT{RESET}  {DIM}{now}{RESET}")
    print(f"{C}{'─'*width}{RESET}")
    print(f"  {DIM}Target   {RESET}  {W}{target}{RESET}")
    print(f"  {DIM}IP       {RESET}  {W}{ip}{RESET}")
    print(f"  {DIM}Hostname {RESET}  {W}{hostname}{RESET}")
    print(f"  {DIM}Scanned  {RESET}  {W}{total_scanned} ports in {elapsed:.2f}s{RESET}")
    print(f"{C}{'─'*width}{RESET}\n")

    if not open_ports:
        print(f"  {Y}No open ports found.{RESET}\n")
        return

    print(f"  {BOLD}OPEN PORTS{RESET}\n")
    print(f"  {'PORT':<8} {'SERVICE':<18} {'FLAG':<10} BANNER")
    print(f"  {'─'*7}  {'─'*17}  {'─'*9}  {'─'*24}")

    findings = []

    for p in open_ports:
        port    = p["port"]
        service = p["service"]
        banner  = p["banner"] or "—"
        risky   = p["risky"]

        flag     = f"{R}[RISKY]{RESET}" if risky else f"{G}[OK]{RESET}   "
        port_str = f"{Y}{port}{RESET}" if risky else f"{G}{port}{RESET}"

        print(f"  {port_str:<8} {service:<18} {flag}  {DIM}{banner[:40]}{RESET}")

        if risky:
            findings.append((port, service))

    # Security findings summary
    if findings:
        print(f"\n{C}{'─'*width}{RESET}")
        print(f"\n  {R}{BOLD}⚠  SECURITY FINDINGS{RESET}\n")
        for port, service in findings:
            advice = {
                23:    "Telnet transmits credentials in plaintext. Replace with SSH.",
                21:    "FTP transmits credentials in plaintext. Use SFTP instead.",
                445:   "SMB exposed — common ransomware vector. Restrict access.",
                3389:  "RDP exposed to network — common brute-force target.",
                5900:  "VNC exposed — ensure strong password or VPN-gate it.",
                6379:  "Redis with no auth — likely exploitable for RCE.",
                27017: "MongoDB exposed — check authentication is enabled.",
                161:   "SNMP exposed — can leak system info. Restrict access.",
                111:   "RPC portmapper exposed — restrict with firewall rules.",
                2049:  "NFS exposed — verify export permissions are locked down.",
            }.get(port, f"Port {port} flagged — review exposure.")
            print(f"  {R}•{RESET} {Y}Port {port} ({service}){RESET}: {advice}")
        print()

    print(f"{C}{'─'*width}{RESET}\n")


# ─── Main ──────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Lightweight network recon tool",
        epilog="Example: python recon.py scanme.nmap.org --ports 1-1024"
    )
    parser.add_argument("target", help="Hostname or IP address to scan")
    parser.add_argument("--ports", default=None,
                        help="Port range (1-1024) or list (22,80,443). Default: top 20")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("--threads", type=int, default=100,
                        help="Concurrent threads (default: 100)")
    args = parser.parse_args()

    print_banner()

    # Resolve target
    print(f"  {DIM}Resolving {args.target}...{RESET}")
    ip, hostname = resolve_target(args.target)
    print(f"  {G}✓{RESET} Resolved to {W}{ip}{RESET}\n")

    # Parse ports
    if args.ports:
        ports = parse_ports(args.ports)
    else:
        ports = DEFAULT_PORTS

    print(f"  {DIM}Scanning {len(ports)} ports with {args.threads} threads "
          f"(timeout: {args.timeout}s)...{RESET}\n")

    # Concurrent port scan
    open_ports = []
    start = datetime.now()

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {
            executor.submit(scan_port, ip, port, args.timeout): port
            for port in ports
        }
        done = 0
        for future in concurrent.futures.as_completed(futures):
            done += 1
            result = future.result()
            if result:
                open_ports.append(result)
            # Simple progress indicator
            bar_len = 30
            filled  = int(bar_len * done / len(ports))
            bar     = "█" * filled + "░" * (bar_len - filled)
            print(f"\r  [{C}{bar}{RESET}] {done}/{len(ports)}", end="", flush=True)

    elapsed = (datetime.now() - start).total_seconds()
    print()  # newline after progress bar

    open_ports.sort(key=lambda x: x["port"])
    print_report(args.target, ip, hostname, open_ports, len(ports), elapsed)


if __name__ == "__main__":
    main()
