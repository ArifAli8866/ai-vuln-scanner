"""
scanner.py - Vulnerability Scanning Module
Handles Nmap port scanning and HTTP header/web security checks
"""

import nmap
import requests
import socket
import json
from urllib.parse import urlparse


def extract_host(target: str) -> str:
    """Extract hostname/IP from URL or plain host input."""
    if target.startswith("http://") or target.startswith("https://"):
        parsed = urlparse(target)
        return parsed.hostname
    return target


def run_nmap_scan(target: str) -> dict:
    """
    Run an Nmap scan on the target host.
    Detects open ports, services, and versions.
    """
    host = extract_host(target)
    results = {
        "host": host,
        "open_ports": [],
        "os_guess": "Unknown",
        "scan_error": None
    }

    try:
        nm = nmap.PortScanner()
        # -sV = service version detection, -T4 = fast timing, --top-ports 100 = scan top 100 ports
        nm.scan(hosts=host, arguments="-sV -T4 --top-ports 100")

        for scanned_host in nm.all_hosts():
            results["host"] = scanned_host

            # Try to get OS guess
            if "osmatch" in nm[scanned_host]:
                os_matches = nm[scanned_host]["osmatch"]
                if os_matches:
                    results["os_guess"] = os_matches[0].get("name", "Unknown")

            # Get open ports and service info
            for proto in nm[scanned_host].all_protocols():
                ports = nm[scanned_host][proto].keys()
                for port in sorted(ports):
                    port_data = nm[scanned_host][proto][port]
                    if port_data["state"] == "open":
                        results["open_ports"].append({
                            "port": port,
                            "protocol": proto,
                            "service": port_data.get("name", "unknown"),
                            "version": port_data.get("version", ""),
                            "product": port_data.get("product", ""),
                            "state": port_data["state"]
                        })

    except nmap.PortScannerError as e:
        results["scan_error"] = f"Nmap error: {str(e)}. Make sure nmap is installed: sudo apt install nmap"
    except Exception as e:
        results["scan_error"] = f"Scan failed: {str(e)}"

    return results


def run_http_scan(target: str) -> dict:
    """
    Scan HTTP/HTTPS security headers and check for common web vulnerabilities.
    """
    # Ensure target has a scheme
    if not target.startswith("http://") and not target.startswith("https://"):
        target = "http://" + target

    results = {
        "url": target,
        "status_code": None,
        "server": None,
        "security_headers": {},
        "missing_headers": [],
        "cookies": [],
        "ssl_enabled": target.startswith("https://"),
        "redirects": [],
        "scan_error": None,
        "interesting_findings": []
    }

    # Important security headers to check
    important_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "X-XSS-Protection",
        "Referrer-Policy",
        "Permissions-Policy",
        "Cache-Control"
    ]

    try:
        response = requests.get(
            target,
            timeout=10,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (Security Scanner)"},
            verify=False  # Allow self-signed certs for scanning
        )

        results["status_code"] = response.status_code

        # Server header (often reveals technology)
        if "Server" in response.headers:
            results["server"] = response.headers["Server"]
            results["interesting_findings"].append(
                f"Server header exposed: {response.headers['Server']}"
            )

        # X-Powered-By header
        if "X-Powered-By" in response.headers:
            results["interesting_findings"].append(
                f"X-Powered-By header exposed: {response.headers['X-Powered-By']}"
            )

        # Check all security headers
        for header in important_headers:
            if header in response.headers:
                results["security_headers"][header] = response.headers[header]
            else:
                results["missing_headers"].append(header)

        # Analyze cookies
        for cookie in response.cookies:
            cookie_issues = []
            if not cookie.secure:
                cookie_issues.append("Missing Secure flag")
            if not cookie.has_nonstandard_attr("HttpOnly"):
                cookie_issues.append("Missing HttpOnly flag")
            results["cookies"].append({
                "name": cookie.name,
                "secure": cookie.secure,
                "issues": cookie_issues
            })

        # Track redirects
        for r in response.history:
            results["redirects"].append({
                "url": r.url,
                "status": r.status_code
            })

        # Check for directory listing clues
        if "Index of /" in response.text or "Directory listing" in response.text:
            results["interesting_findings"].append("Possible directory listing enabled!")

        # Check for common admin paths in response (basic check)
        if response.status_code == 200:
            parsed = urlparse(target)
            base = f"{parsed.scheme}://{parsed.netloc}"
            common_paths = ["/admin", "/login", "/wp-admin", "/phpmyadmin", "/.env", "/config"]
            for path in common_paths:
                try:
                    r = requests.get(base + path, timeout=5, verify=False)
                    if r.status_code in [200, 301, 302, 403]:
                        results["interesting_findings"].append(
                            f"Sensitive path found: {path} (HTTP {r.status_code})"
                        )
                except:
                    pass

    except requests.exceptions.SSLError:
        results["scan_error"] = "SSL certificate error (possibly self-signed or expired)"
        results["interesting_findings"].append("SSL/TLS issue detected")
    except requests.exceptions.ConnectionError:
        results["scan_error"] = "Could not connect to target. Check the URL and network."
    except requests.exceptions.Timeout:
        results["scan_error"] = "Request timed out. Target may be slow or unreachable."
    except Exception as e:
        results["scan_error"] = f"HTTP scan error: {str(e)}"

    return results


def run_full_scan(target: str) -> dict:
    """
    Run both Nmap and HTTP scans, combine results.
    """
    print(f"[*] Starting full scan on: {target}")

    full_results = {
        "target": target,
        "nmap_results": {},
        "http_results": {},
        "summary": []
    }

    # Run Nmap scan
    print("[*] Running Nmap port scan...")
    full_results["nmap_results"] = run_nmap_scan(target)

    # Run HTTP scan (only if it looks like a web target)
    print("[*] Running HTTP security scan...")
    full_results["http_results"] = run_http_scan(target)

    # Build a simple text summary for AI analysis
    summary_lines = []

    nmap = full_results["nmap_results"]
    if nmap.get("open_ports"):
        summary_lines.append(f"Open ports found: {len(nmap['open_ports'])}")
        for p in nmap["open_ports"]:
            line = f"  - Port {p['port']}/{p['protocol']}: {p['service']}"
            if p.get("product"):
                line += f" ({p['product']} {p.get('version', '')})"
            summary_lines.append(line)
    elif nmap.get("scan_error"):
        summary_lines.append(f"Nmap scan error: {nmap['scan_error']}")

    http = full_results["http_results"]
    if http.get("missing_headers"):
        summary_lines.append(f"Missing security headers: {', '.join(http['missing_headers'])}")
    if http.get("interesting_findings"):
        for finding in http["interesting_findings"]:
            summary_lines.append(f"Finding: {finding}")
    if http.get("cookies"):
        for cookie in http["cookies"]:
            if cookie.get("issues"):
                summary_lines.append(f"Cookie '{cookie['name']}' issues: {', '.join(cookie['issues'])}")

    full_results["summary"] = summary_lines
    print("[*] Scan complete.")
    return full_results
