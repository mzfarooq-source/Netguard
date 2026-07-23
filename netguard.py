#!/usr/bin/env python3
"""
=================================================================================
 NetGuard - A Lightweight Multi-threaded Network Port Scanner
=================================================================================
 Author  : Zohaib Farooq
 Purpose : Educational / authorized network security assessment tool.
 Warning : Only scan hosts and networks you own or have written permission
           to test. Unauthorized scanning may be illegal in your country.
=================================================================================

This tool is organized into clearly labeled SECTIONS so it is easy to read,
present in a report, and extend later:

    SECTION 1 : Imports & Global Constants
    SECTION 2 : Startup Banner
    SECTION 3 : Command Line Argument Parsing
    SECTION 4 : Helper / Utility Functions
    SECTION 5 : Core Scanning Logic (single port + banner grabbing)
    SECTION 6 : Multi-threaded Scan Controller
    SECTION 7 : Report Generation (TXT / CSV / JSON)
    SECTION 8 : Main Program Flow
    SECTION 9 : Entry Point
"""

# =================================================================================
# SECTION 1 : Imports & Global Constants
# =================================================================================
import socket
import sys
import os
import json
import csv
import argparse
import threading
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

TOOL_NAME = "NetGuard"
TOOL_VERSION = "1.0.0"
TOOL_AUTHOR = "Zohaib Farooq"

# A small, well-known dictionary that maps common ports to their typical service
# name. This is used only to LABEL results for the report; it does not affect
# the scanning logic itself.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
}

DEFAULT_TIMEOUT = 1.0      # seconds, per-socket connection timeout
DEFAULT_THREADS = 100      # number of worker threads in the pool

# Thread-safe lock so multiple worker threads never write to shared state at once
results_lock = threading.Lock()

# ANSI color codes for the terminal banner and highlighted output.
# These degrade harmlessly on terminals that don't support color.
class Colors:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


# =================================================================================
# SECTION 2 : Startup Banner
# =================================================================================
def show_banner():
    """
    Displays a startup banner when the tool launches, similar in spirit to the
    intro screens shown by well-known security tools (e.g. Metasploit's console).
    This gives the tool a professional identity and immediately tells the user
    what they are running, which version, and who built it.
    """
    # Enable ANSI escape codes on older Windows terminals
    if os.name == "nt":
        os.system("")

    art = r"""
   _   _      _    ____                     _
  | \ | | ___| |_ / ___|_   _  __ _ _ __ __| |
  |  \| |/ _ \ __| |  _| | | |/ _` | '__/ _` |
  | |\  |  __/ |_| |_| | |_| | (_| | | | (_| |
  |_| \_|\___|\__|\____|\__,_|\__,_|_|  \__,_|
"""
    c = Colors
    print(f"{c.CYAN}{c.BOLD}{art}{c.RESET}")
    print(f"{c.DIM}  ------------------------------------------------------------{c.RESET}")
    print(f"  {c.BOLD}{TOOL_NAME}{c.RESET} v{TOOL_VERSION}  {c.DIM}|{c.RESET}  Multi-threaded Network Port Scanner")
    print(f"  {c.GREEN}Created by {TOOL_AUTHOR}{c.RESET}")
    print(f"{c.DIM}  ------------------------------------------------------------{c.RESET}")
    print(f"  {c.YELLOW}[i]{c.RESET} {len(COMMON_PORTS)} known service signatures loaded")
    print(f"  {c.YELLOW}[i]{c.RESET} Default timeout: {DEFAULT_TIMEOUT}s   |   Default threads: {DEFAULT_THREADS}")
    print(f"  {c.RED}[!]{c.RESET} For authorized security testing only. Use responsibly.")
    print(f"{c.DIM}  ------------------------------------------------------------{c.RESET}\n")


# =================================================================================
# SECTION 3 : Command Line Argument Parsing
# =================================================================================
def parse_arguments():
    """
    Reads and validates the arguments the user passes on the command line.

    Example usage:
        python netguard.py -t 192.168.1.1 -p 1-1024
        python netguard.py -t scanme.example.com -p 22,80,443 --threads 200
    """
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=f"{TOOL_NAME} - A lightweight multi-threaded network port scanner "
                     f"for authorized security testing.",
    )
    parser.add_argument(
        "-t", "--target", required=True,
        help="Target IP address or hostname (e.g. 192.168.1.10 or example.com)"
    )
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help="Port(s) to scan. Accepts a range 'START-END' or a comma list "
             "'22,80,443'. Default: 1-1024"
    )
    parser.add_argument(
        "--threads", type=int, default=DEFAULT_THREADS,
        help=f"Number of concurrent worker threads. Default: {DEFAULT_THREADS}"
    )
    parser.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT,
        help=f"Socket connection timeout in seconds. Default: {DEFAULT_TIMEOUT}"
    )
    parser.add_argument(
        "-o", "--output", default=None,
        help="Optional path to save the report. File extension decides the "
             "format: .json, .csv, or .txt"
    )
    parser.add_argument(
        "--no-banner", action="store_true",
        help="Skip the startup banner (useful when piping output to a file/script)"
    )
    return parser.parse_args()


def expand_port_list(port_arg):
    """
    Converts the user's --ports argument into a clean list of integers.

    Supports two formats:
      1) A range,  e.g. "1-1024"
      2) A comma-separated list, e.g. "22,80,443"
    """
    ports = []
    if "-" in port_arg:
        start, end = port_arg.split("-")
        ports = list(range(int(start), int(end) + 1))
    else:
        ports = [int(p.strip()) for p in port_arg.split(",")]

    # Basic sanity check so a typo doesn't crash the whole scan later
    ports = [p for p in ports if 1 <= p <= 65535]
    return sorted(set(ports))


# =================================================================================
# SECTION 4 : Helper / Utility Functions
# =================================================================================
def resolve_target(target):
    """
    Resolves a hostname to an IP address. If the target is already an IP,
    socket.gethostbyname simply returns it unchanged. Exits cleanly with a
    friendly message if the hostname cannot be resolved (typo, no internet, etc.)
    """
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve target '{target}'. Check the spelling "
              f"or your network connection.")
        sys.exit(1)


def get_service_name(port):
    """Looks up a friendly service name for a port, falling back to 'Unknown'."""
    return COMMON_PORTS.get(port, "Unknown")


def grab_banner(sock):
    """
    Attempts to read a short 'banner' string from an already-open socket.
    Many services (FTP, SSH, SMTP) announce themselves as soon as a client
    connects, e.g. "220 (vsFTPd 3.0.3)". This is useful for fingerprinting
    what software is actually running behind an open port.
    """
    try:
        sock.settimeout(0.5)
        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner if banner else "No banner"
    except Exception:
        return "No banner"


# =================================================================================
# SECTION 5 : Core Scanning Logic (single port + banner grabbing)
# =================================================================================
def scan_single_port(target_ip, port, timeout):
    """
    Attempts a TCP 'connect scan' against ONE port.

    A connect scan simply tries to complete the normal TCP three-way
    handshake (SYN -> SYN/ACK -> ACK). If it succeeds, the port is OPEN.
    If the connection is refused or times out, the port is treated as
    CLOSED / FILTERED. This is the safest and most portable scan technique
    because it does not require raw sockets or admin/root privileges.

    Returns a dictionary describing the result, or None if the port is closed.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        connection_result = sock.connect_ex((target_ip, port))
        if connection_result == 0:
            # 0 means the handshake succeeded -> port is open
            banner = grab_banner(sock)
            return {
                "port": port,
                "state": "OPEN",
                "service": get_service_name(port),
                "banner": banner,
            }
        return None
    except socket.error:
        return None
    finally:
        sock.close()


# =================================================================================
# SECTION 6 : Multi-threaded Scan Controller
# =================================================================================
def run_scan(target_ip, ports, threads, timeout):
    """
    Coordinates scanning many ports in parallel using a ThreadPoolExecutor.

    Scanning ports one-by-one would be extremely slow (a 1-second timeout
    per port x 1024 ports = ~17 minutes). Using a thread pool lets us test
    many ports at the same time, cutting a full 1-1024 scan down to a few
    seconds on a typical network.
    """
    open_ports = []
    total_ports = len(ports)
    completed = 0
    c = Colors

    print(f"[*] Starting scan on {target_ip}")
    print(f"[*] Scanning {total_ports} ports using {threads} threads...\n")

    start_time = time.time()

    with ThreadPoolExecutor(max_workers=threads) as executor:
        # Submit every port scan job to the thread pool at once
        future_to_port = {
            executor.submit(scan_single_port, target_ip, port, timeout): port
            for port in ports
        }

        for future in as_completed(future_to_port):
            completed += 1
            result = future.result()
            if result:
                with results_lock:
                    open_ports.append(result)
                print(f"{c.GREEN}[+] Port {result['port']:<5} OPEN{c.RESET}   "
                      f"({result['service']}) - {result['banner']}")

            # Lightweight progress indicator every 200 ports checked
            if completed % 200 == 0 or completed == total_ports:
                print(f"    ... {completed}/{total_ports} ports checked")

    elapsed = time.time() - start_time
    open_ports.sort(key=lambda r: r["port"])

    print(f"\n[*] Scan finished in {elapsed:.2f} seconds.")
    print(f"[*] {len(open_ports)} open port(s) found.\n")

    return open_ports, elapsed


# =================================================================================
# SECTION 7 : Report Generation (TXT / CSV / JSON)
# =================================================================================
def save_report(target, open_ports, elapsed, output_path):
    """
    Saves the scan results to disk in a format chosen by the file extension:
        .json -> machine-readable, good for feeding into other tools
        .csv  -> opens directly in Excel / Google Sheets
        .txt  -> simple, human-readable text summary (default fallback)
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if output_path.endswith(".json"):
        data = {
            "tool": TOOL_NAME,
            "target": target,
            "scan_time": timestamp,
            "duration_seconds": round(elapsed, 2),
            "open_ports": open_ports,
        }
        with open(output_path, "w") as f:
            json.dump(data, f, indent=4)

    elif output_path.endswith(".csv"):
        with open(output_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Port", "State", "Service", "Banner"])
            for r in open_ports:
                writer.writerow([r["port"], r["state"], r["service"], r["banner"]])

    else:
        with open(output_path, "w") as f:
            f.write(f"{TOOL_NAME} Report\n")
            f.write(f"Target      : {target}\n")
            f.write(f"Scan Time   : {timestamp}\n")
            f.write(f"Duration    : {elapsed:.2f} seconds\n")
            f.write(f"Open Ports  : {len(open_ports)}\n")
            f.write("-" * 50 + "\n")
            for r in open_ports:
                f.write(f"Port {r['port']:<6} {r['state']:<6} "
                        f"{r['service']:<10} {r['banner']}\n")

    print(f"[*] Report saved to: {output_path}")


# =================================================================================
# SECTION 8 : Main Program Flow
# =================================================================================
def main():
    args = parse_arguments()

    if not args.no_banner:
        show_banner()

    target_ip = resolve_target(args.target)
    ports = expand_port_list(args.ports)

    if args.target != target_ip:
        print(f"[*] Resolved '{args.target}' -> {target_ip}")

    open_ports, elapsed = run_scan(target_ip, ports, args.threads, args.timeout)

    # Print a clean summary table to the console
    if open_ports:
        print(f"{'PORT':<8}{'STATE':<8}{'SERVICE':<12}{'BANNER'}")
        print("-" * 60)
        for r in open_ports:
            print(f"{r['port']:<8}{r['state']:<8}{r['service']:<12}{r['banner']}")
    else:
        print("[*] No open ports were found in the given range.")

    if args.output:
        save_report(args.target, open_ports, elapsed, args.output)


# =================================================================================
# SECTION 9 : Entry Point
# =================================================================================
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user. Exiting.")
        sys.exit(0)
