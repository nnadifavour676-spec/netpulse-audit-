# NetPulse Audit

A lightweight, zero-dependency Python CLI tool for auditing exposed TCP ports and inspecting TLS/SSL certificate expiration dates on web servers.

## Features
- **Concurrent Port Scanning:** Uses `concurrent.futures.ThreadPoolExecutor` to scan common or custom TCP ports rapidly without blocking.
- **TLS/SSL Certificate Inspection:** Connects via Python's `ssl` module to verify certificate validity and calculate remaining days before expiration.
- **JSON Reporting:** Exports structured audit results to a `.json` file for automation pipelines.

## Usage

Run a default audit against a domain:
```bash
python audit.py example.com
```

Scan specific ports and export the report to JSON:
```bash
python audit.py example.com -p 22 80 443 8080 -o report.json
```
