import argparse
import concurrent.futures
import json
import socket
import ssl
from datetime import datetime, timezone

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
}


def scan_port(host: str, port: int, timeout: float = 1.5) -> dict | None:
    """Checks if a single TCP port is open on the target host."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"port": port, "service": COMMON_PORTS.get(port, "Unknown"), "status": "open"}
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def check_ssl_expiry(host: str, port: int = 443, timeout: float = 3.0) -> dict:
    """Retrieves the TLS/SSL certificate expiration date and days remaining."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                expiry_str = cert["notAfter"]
                expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                days_left = (expiry_date - datetime.now(timezone.utc)).days
                return {
                    "valid": days_left > 0,
                    "expires_on": expiry_date.strftime("%Y-%m-%d"),
                    "days_remaining": days_left,
                }
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


def run_audit(host: str, ports: list[int]) -> dict:
    """Runs concurrent port scans and SSL inspection for a target domain."""
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(scan_port, host, port): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda item: item["port"])
    ssl_info = check_ssl_expiry(host)

    return {
        "target": host,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "open_ports": open_ports,
        "ssl_certificate": ssl_info,
    }


def main():
    parser = argparse.ArgumentParser(
        description="NetPulse Audit: Concurrent TCP port scanner and TLS certificate inspector."
    )
    parser.add_argument("host", help="Target domain or IPv4 address (e.g., example.com)")
    parser.add_argument(
        "-p",
        "--ports",
        nargs="+",
        type=int,
        default=list(COMMON_PORTS.keys()),
        help="Custom list of ports to scan (defaults to common service ports)",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Optional file path to save the audit report as JSON",
    )
    args = parser.parse_args()

    print(f"[*] Running security audit on {args.host}...")
    report = run_audit(args.host, args.ports)

    print(f"\n[+] Open Ports ({len(report['open_ports'])} found):")
    for entry in report["open_ports"]:
        print(f"  - Port {entry['port']} ({entry['service']}): OPEN")

    ssl_data = report["ssl_certificate"]
    print("\n[+] TLS/SSL Certificate Status:")
    if "days_remaining" in ssl_data:
        print(f"  - Expires on: {ssl_data['expires_on']} ({ssl_data['days_remaining']} days left)")
    else:
        print(f"  - Unavailable / Error: {ssl_data.get('error')}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\n[*] Report saved to {args.output}")


if __name__ == "__main__":
    main()
