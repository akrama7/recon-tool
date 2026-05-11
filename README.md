# recon.py — Network Reconnaissance Tool

A lightweight command-line tool for network reconnaissance. Scans a target host for open ports, grabs service banners, performs reverse DNS lookup, and flags security risks — all with zero external dependencies.

```
  ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
```

## Features

- TCP port scanning with configurable threads and timeout
- Service banner grabbing (SSH version, FTP greeting, HTTP server header)
- Reverse DNS lookup
- Security risk flagging for dangerous exposed services (Telnet, RDP, Redis, MongoDB, etc.)
- Actionable remediation advice per finding
- Clean color-coded terminal output with live progress bar

## Usage

```bash
# Scan top 20 common ports (default)
python recon.py scanme.nmap.org

# Scan a port range
python recon.py 45.33.32.156 --ports 1-1024

# Scan specific ports
python recon.py example.com --ports 22,80,443,3306,3389

# Faster scan with lower timeout
python recon.py 192.168.1.1 --ports 1-65535 --timeout 0.3 --threads 200
```

## Example Output

```
  Target     scanme.nmap.org
  IP         45.33.32.156
  Hostname   N/A
  Scanned    20 ports in 1.24s

  OPEN PORTS

  PORT     SERVICE            FLAG       BANNER
  ───────  ─────────────────  ─────────  ────────────────────────
  22       SSH                [OK]       SSH-2.0-OpenSSH_6.6.1p1
  80       HTTP               [OK]       Apache/2.4.7 (Ubuntu)

```

## No Dependencies

Uses only Python standard library — `socket`, `concurrent.futures`, `argparse`. Nothing to install.

```bash
python recon.py <target>   # that's it
```

## Legal

Only scan hosts you own or have explicit permission to scan. `scanme.nmap.org` is a legal public target provided by the nmap project for testing.
