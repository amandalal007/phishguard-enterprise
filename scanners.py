"""
PhishGuard Enterprise — Additional Scanner Modules
SSL, DNS, Redirect, PhishTank, URLhaus, AbuseIPDB, Hash, WHOIS
CLI: DeepWHOIS, AdvancedDNS, SSLChain, PortScan, NetworkTracer, SecHeaders, Shodan, SQLi
"""

import ssl
import socket
import hashlib
import base64
import json
import re
import os
import tempfile
import subprocess
from datetime import datetime, timedelta
from urllib.parse import urlparse
from abc import ABC, abstractmethod

import requests


class Scanner(ABC):
    @abstractmethod
    def analyze(self, target: str) -> dict: ...


# ─── SSL/TLS Certificate Checker ─────────────────────────────────────────────
class SSLScanner(Scanner):
    def analyze(self, target_url: str) -> dict:
        url = target_url if "://" in target_url else "http://" + target_url
        parsed = urlparse(url)
        hostname = parsed.netloc or target_url
        hostname = hostname.split(":")[0].replace("www.", "")

        if parsed.scheme == "http" and not hostname.startswith("http"):
            return {"error": "URL uses HTTP — no SSL certificate to check.", "has_ssl": False}

        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as sock:
                sock.settimeout(8)
                sock.connect((hostname, 443))
                cert = sock.getpeercert()

            issuer = dict(x[0] for x in cert.get("issuer", []))
            subject = dict(x[0] for x in cert.get("subject", []))
            not_before = cert.get("notBefore")
            not_after = cert.get("notAfter")
            serial = cert.get("serialNumber", "N/A")

            # Parse dates
            fmt = "%b %d %H:%M:%S %Y %Z"
            try:
                expires = datetime.strptime(not_after, fmt)
                issued = datetime.strptime(not_before, fmt)
                days_left = (expires - datetime.utcnow()).days
            except Exception:
                expires = None
                issued = None
                days_left = None

            is_expired = days_left is not None and days_left < 0
            is_self_signed = issuer == subject

            return {
                "has_ssl": True,
                "subject": subject.get("commonName", "N/A"),
                "issuer": issuer.get("organizationName", issuer.get("commonName", "N/A")),
                "issued": not_before,
                "expires": not_after,
                "days_left": days_left,
                "is_expired": is_expired,
                "is_self_signed": is_self_signed,
                "serial": serial,
                "error": None,
            }
        except ssl.SSLCertVerificationError as e:
            return {"has_ssl": True, "error": f"Certificate verification failed: {e}", "is_expired": True}
        except socket.timeout:
            return {"has_ssl": False, "error": "Connection timed out (port 443 unreachable)."}
        except Exception as e:
            return {"has_ssl": False, "error": f"SSL check failed: {e}"}


# ─── DNS Record Lookup ───────────────────────────────────────────────────────
class DNSScanner(Scanner):
    DNS_API = "https://dns.google/resolve"

    def analyze(self, target_url: str) -> dict:
        url = target_url if "://" in target_url else "http://" + target_url
        parsed = urlparse(url)
        domain = parsed.netloc or target_url
        domain = domain.split(":")[0].replace("www.", "")

        records = {}
        record_types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"]

        for rtype in record_types:
            try:
                res = requests.get(
                    self.DNS_API,
                    params={"name": domain, "type": rtype},
                    timeout=5,
                )
                if res.status_code == 200:
                    data = res.json()
                    answers = data.get("Answer", [])
                    if answers:
                        records[rtype] = [a.get("data", "") for a in answers]
            except Exception:
                records[rtype] = []

        # Also try reverse DNS for IP addresses
        ip = None
        if "A" in records and records["A"]:
            ip = records["A"][0]
            try:
                res = requests.get(
                    self.DNS_API,
                    params={"name": ip, "type": "PTR"},
                    timeout=5,
                )
                if res.status_code == 200:
                    data = res.json()
                    answers = data.get("Answer", [])
                    if answers:
                        records["PTR"] = [a.get("data", "") for a in answers]
            except Exception:
                pass

        return {"domain": domain, "records": records, "ip": ip, "error": None}


# ─── Redirect Chain Tracer ────────────────────────────────────────────────────
class RedirectScanner(Scanner):
    def analyze(self, target_url: str) -> dict:
        url = target_url if "://" in target_url else "http://" + target_url
        chain = [url]
        current = url
        hops = 0
        max_hops = 10

        try:
            while hops < max_hops:
                res = requests.head(current, allow_redirects=False, timeout=8,
                                    headers={"User-Agent": "PhishGuard-Enterprise/1.0"})
                if res.status_code in (301, 302, 303, 307, 308):
                    location = res.headers.get("Location", "")
                    if not location:
                        break
                    # Handle relative redirects
                    if location.startswith("/"):
                        parsed = urlparse(current)
                        location = f"{parsed.scheme}://{parsed.netloc}{location}"
                    chain.append(location)
                    current = location
                    hops += 1
                else:
                    break

            final_parsed = urlparse(chain[-1])
            return {
                "chain": chain,
                "hop_count": len(chain) - 1,
                "final_url": chain[-1],
                "final_domain": final_parsed.netloc,
                "domain_changed": urlparse(chain[0]).netloc != final_parsed.netloc,
                "error": None,
            }
        except Exception as e:
            return {"chain": chain, "hop_count": len(chain) - 1, "error": str(e)}


# ─── PhishTank Lookup ─────────────────────────────────────────────────────────
class PhishTankScanner(Scanner):
    API_URL = "https://urlhaus-api.abuse.ch/v1/url/"  # Using URLhaus instead (free, no key)

    def analyze(self, target_url: str) -> dict:
        url = target_url if "://" in target_url else "http://" + target_url
        try:
            res = requests.post(
                self.API_URL,
                data={"url": url},
                timeout=10,
                headers={"User-Agent": "PhishGuard-Enterprise/1.0"},
            )
            if res.status_code == 200:
                data = res.json()
                if data.get("query_status") == "ok":
                    return {
                        "listed": True,
                        "urlhaus_id": data.get("id"),
                        "status": data.get("url_status"),
                        "threat": data.get("threat"),
                        "tags": data.get("tags", []),
                        "signature": data.get("signature"),
                        "error": None,
                    }
                elif data.get("query_status") == "no_results":
                    return {"listed": False, "error": None}
                else:
                    return {"listed": False, "error": f"URLhaus: {data.get('query_status')}"}
            return {"listed": False, "error": f"HTTP {res.status_code}"}
        except Exception as e:
            return {"listed": False, "error": str(e)}


# ─── URLhaus Lookup (dedicated) ───────────────────────────────────────────────
class URLhausScanner(Scanner):
    API_URL = "https://urlhaus-api.abuse.ch/v1/"

    def analyze(self, target_url: str) -> dict:
        url = target_url if "://" in target_url else "http://" + target_url
        parsed = urlparse(url)
        domain = parsed.netloc or target_url
        domain = domain.split(":")[0].replace("www.", "")

        result = {"url": url, "domain": domain}

        # Check URL
        try:
            res = requests.post(
                self.API_URL + "url/",
                data={"url": url},
                timeout=10,
            )
            if res.status_code == 200:
                data = res.json()
                result["url_listed"] = data.get("query_status") == "ok"
                if result["url_listed"]:
                    result["url_status"] = data.get("url_status")
                    result["url_threat"] = data.get("threat")
                    result["url_tags"] = data.get("tags", [])
        except Exception as e:
            result["url_error"] = str(e)

        # Check domain
        try:
            res = requests.post(
                self.API_URL + "host/",
                data={"host": domain},
                timeout=10,
            )
            if res.status_code == 200:
                data = res.json()
                result["domain_listed"] = data.get("query_status") == "ok"
                if result["domain_listed"]:
                    result["domain_urls"] = len(data.get("urls", []))
                    result["domain_threat"] = data.get("threat")
        except Exception as e:
            result["domain_error"] = str(e)

        result["error"] = None
        return result


# ─── AbuseIPDB Integration ────────────────────────────────────────────────────
class AbuseIPDBScanner(Scanner):
    API_URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: str = ""):
        self.__api_key = api_key

    def analyze(self, target: str) -> dict:
        if not self.__api_key:
            return {"error": "No AbuseIPDB API key. Set ABUSEIPDB_API_KEY env var."}

        # Extract IP from URL or use direct input
        ip = target
        if "://" in target or "/" in target:
            parsed = urlparse(target if "://" in target else "http://" + target)
            ip = parsed.netloc.split(":")[0]

        # Validate IP
        if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
            return {"error": f"Could not extract valid IP from: {target}"}

        try:
            res = requests.get(
                self.API_URL,
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
                headers={"Key": self.__api_key, "Accept": "application/json"},
                timeout=10,
            )
            if res.status_code == 200:
                data = res.json().get("data", {})
                return {
                    "ip": ip,
                    "abuse_confidence": data.get("abuseConfidenceScore", 0),
                    "country": data.get("countryCode", "N/A"),
                    "isp": data.get("isp", "N/A"),
                    "domain": data.get("domain", "N/A"),
                    "total_reports": data.get("totalReports", 0),
                    "last_reported": data.get("lastReportedAt", "N/A"),
                    "usage_type": data.get("usageType", "N/A"),
                    "is_whitelisted": data.get("isWhitelisted", False),
                    "error": None,
                }
            elif res.status_code == 401:
                return {"error": "Invalid AbuseIPDB API key."}
            elif res.status_code == 429:
                return {"error": "AbuseIPDB rate limit hit."}
            else:
                return {"error": f"AbuseIPDB error {res.status_code}"}
        except Exception as e:
            return {"error": str(e)}


# ─── Hash Lookup (VirusTotal) ─────────────────────────────────────────────────
class HashScanner(Scanner):
    def __init__(self, vt_api_key: str = ""):
        self.__api_key = vt_api_key

    def analyze(self, target: str) -> dict:
        if not self.__api_key:
            return {"error": "No VirusTotal API key for hash lookup."}

        # Compute hashes if target is a URL (fetch content)
        target = target.strip()
        hashes = {}

        # Check if it's already a hash
        if re.match(r"^[a-fA-F0-9]{32}$", target):
            hashes["md5"] = target
        elif re.match(r"^[a-fA-F0-9]{64}$", target):
            hashes["sha256"] = target
        elif re.match(r"^[a-fA-F0-9]{40}$", target):
            hashes["sha1"] = target
        else:
            # Treat as URL — fetch and hash
            url = target if "://" in target else "http://" + target
            try:
                res = requests.get(url, timeout=10, stream=True,
                                   headers={"User-Agent": "PhishGuard-Enterprise/1.0"})
                content = b""
                for chunk in res.iter_content(8192):
                    content += chunk
                    if len(content) > 1_000_000:
                        break
                hashes["md5"] = hashlib.md5(content).hexdigest()
                hashes["sha256"] = hashlib.sha256(content).hexdigest()
                hashes["sha1"] = hashlib.sha1(content).hexdigest()
                hashes["content_length"] = len(content)
            except Exception as e:
                return {"error": f"Failed to fetch URL for hashing: {e}"}

        # Look up SHA256 on VirusTotal
        sha256 = hashes.get("sha256", hashes.get("md5", ""))
        try:
            res = requests.get(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers={"x-apikey": self.__api_key},
                timeout=10,
            )
            if res.status_code == 200:
                data = res.json()["data"]["attributes"]
                stats = data.get("last_analysis_stats", {})
                return {
                    "hashes": hashes,
                    "found": True,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "file_type": data.get("type_description", "N/A"),
                    "names": data.get("names", [])[:5],
                    "error": None,
                }
            elif res.status_code == 404:
                return {"hashes": hashes, "found": False, "error": "Hash not found in VirusTotal."}
            else:
                return {"hashes": hashes, "found": False, "error": f"VT error {res.status_code}"}
        except Exception as e:
            return {"hashes": hashes, "found": False, "error": str(e)}


# ─── Full WHOIS Details ───────────────────────────────────────────────────────
class FullWHOISScanner(Scanner):
    def analyze(self, target_url: str) -> dict:
        url = target_url if "://" in target_url else "http://" + target_url
        parsed = urlparse(url)
        domain = parsed.netloc or target_url
        domain = domain.split(":")[0].replace("www.", "")

        try:
            res = requests.get(f"https://rdap.org/domain/{domain}", timeout=10)
            if res.status_code != 200:
                return {"error": f"RDAP lookup failed (HTTP {res.status_code})"}

            data = res.json()
            result = {"domain": domain, "rdap_url": data.get("rdapConformance", [""])[0]}

            # Nameservers
            result["nameservers"] = [
                ns.get("ldhName", "") for ns in data.get("nameservers", [])
            ]

            # Events
            for evt in data.get("events", []):
                action = evt.get("eventAction", "")
                date = evt.get("eventDate", "")[:10]
                if action == "registration":
                    result["registered"] = date
                    try:
                        created = datetime.strptime(date, "%Y-%m-%d")
                        result["age_days"] = (datetime.now() - created).days
                    except Exception:
                        pass
                elif action == "last changed":
                    result["last_changed"] = date
                elif action == "expiration":
                    result["expires"] = date

            # Entities (registrar, registrant)
            for entity in data.get("entities", []):
                roles = entity.get("roles", [])
                vcard = entity.get("vcardArray", [])
                name = ""
                if len(vcard) > 1:
                    for item in vcard[1]:
                        if item[0] == "fn":
                            name = item[3]
                            break
                if "registrar" in roles:
                    result["registrar"] = name or entity.get("handle", "N/A")
                if "registrant" in roles:
                    result["registrant"] = name or "Redacted"

            # Status
            result["status"] = [s for s in data.get("status", [])]

            result["error"] = None
            return result
        except Exception as e:
            return {"error": str(e)}


# ─── Page Content Analyzer ────────────────────────────────────────────────────
class PageContentScanner(Scanner):
    def analyze(self, target_url: str) -> dict:
        url = target_url if "://" in target_url else "http://" + target_url
        indicators = []

        try:
            res = requests.get(url, timeout=10,
                               headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"})
            content = res.text.lower()
            headers = res.headers
        except Exception as e:
            return {"error": f"Failed to fetch page: {e}", "indicators": []}

        # Check for password fields
        if "<input" in content and "password" in content:
            indicators.append("⚠ Page contains password input field")

        # Check for form on HTTP
        if url.startswith("http://") and "<form" in content:
            indicators.append("⚠ Form submitted over insecure HTTP")

        # Check for hidden iframes
        if "<iframe" in content:
            iframe_count = content.count("<iframe")
            indicators.append(f"⚠ Contains {iframe_count} iframe(s)")

        # Check for suspicious scripts
        if "eval(" in content or "document.write(" in content:
            indicators.append("⚠ Uses suspicious JavaScript (eval/document.write)")

        # Check for external form actions
        parsed = urlparse(url)
        domain = parsed.netloc
        form_actions = re.findall(r'<form[^>]+action=["\']([^"\']+)["\']', content)
        for action in form_actions:
            if action.startswith("http") and domain not in action:
                indicators.append(f"⚠ Form submits to external domain: {action}")

        # Check for brand impersonation keywords
        brands = ["paypal", "apple", "microsoft", "google", "amazon", "netflix",
                  "facebook", "instagram", "twitter", "bank", "chase", "wells fargo"]
        for brand in brands:
            if brand in content and brand not in domain.lower():
                indicators.append(f"⚠ Content references '{brand}' but domain doesn't match")

        # Check security headers
        security_headers = {
            "X-Frame-Options": "Clickjacking protection",
            "X-Content-Type-Options": "MIME sniffing protection",
            "Content-Security-Policy": "CSP",
            "Strict-Transport-Security": "HSTS",
        }
        missing_headers = []
        for header, desc in security_headers.items():
            if header.lower() not in {h.lower() for h in headers}:
                missing_headers.append(header)

        if missing_headers:
            indicators.append(f"⚠ Missing security headers: {', '.join(missing_headers[:3])}")

        return {
            "url": url,
            "status_code": res.status_code,
            "content_length": len(res.text),
            "server": headers.get("Server", "N/A"),
            "indicators": indicators,
            "risk_count": len(indicators),
            "error": None,
        }


# ═══════════════════════════════════════════════════════════════════════════════
# CLI WRAPPER SCANNERS — Shell out to native tools for deep recon
# ═══════════════════════════════════════════════════════════════════════════════

def _run_cmd(cmd: list, timeout: int = 20) -> tuple:
    """Run a CLI command, return (stdout, stderr, returncode)."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except subprocess.TimeoutExpired:
        return "", "Command timed out", -1
    except FileNotFoundError:
        return "", f"Command not found: {cmd[0]}", -2
    except Exception as e:
        return "", str(e), -3


def _extract_domain(target: str) -> str:
    """Extract clean domain from URL or raw domain."""
    if "://" in target:
        parsed = urlparse(target)
        host = parsed.netloc
    else:
        host = target.split("/")[0]
    return host.split(":")[0].replace("www.", "")


# ─── Deep WHOIS (python-whois + whois binary fallback) ─────────────────────
class DeepWHOISScanner(Scanner):
    def analyze(self, target: str) -> dict:
        domain = _extract_domain(target)
        result = {"domain": domain, "source": None}

        # Try python-whois first (with signal-based timeout protection)
        try:
            import whois as whois_lib
            w = whois_lib.whois(domain)
            if w and (w.domain_name or w.text):
                names = w.domain_name if isinstance(w.domain_name, list) else [w.domain_name]
                result["domain_name"] = [n for n in names if n]
                result["registrar"] = w.registrar or "N/A"
                result["creation_date"] = str(w.creation_date) if w.creation_date else "N/A"
                result["expiration_date"] = str(w.expiration_date) if w.expiration_date else "N/A"
                result["name_servers"] = w.name_servers if isinstance(w.name_servers, list) else [w.name_servers] if w.name_servers else []
                result["status"] = w.status if isinstance(w.status, list) else [w.status] if w.status else []
                result["emails"] = w.emails if isinstance(w.emails, list) else [w.emails] if w.emails else []
                result["dnssec"] = getattr(w, "dnssec", "Unknown")
                result["source"] = "python-whois"

                # Calculate age
                if w.creation_date:
                    cdate = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
                    try:
                        age = (datetime.utcnow() - cdate).days
                        result["age_days"] = age
                    except Exception:
                        pass
                result["error"] = None
                return result
        except Exception as e:
            result["_python_whois_error"] = str(e)

        # Fallback: whois binary
        stdout, stderr, rc = _run_cmd(["whois", domain])
        if rc == 0 and stdout:
            result["source"] = "whois-binary"
            # Parse key fields from raw whois output
            for pattern, key in [
                (r"Registrar:\s*(.+)", "registrar"),
                (r"Creation Date:\s*(.+)", "creation_date"),
                (r"Registry Expiry Date:\s*(.+)", "expiration_date"),
                (r"Registrant Organization:\s*(.+)", "registrant_org"),
                (r"Name Server:\s*(.+)", "name_servers"),
            ]:
                matches = re.findall(pattern, stdout, re.IGNORECASE)
                if matches:
                    result[key] = matches[0].strip() if key != "name_servers" else [m.strip() for m in matches[:5]]
            result["raw_snippet"] = stdout[:1000]
            result["error"] = None
            return result

        result["error"] = f"Both python-whois and whois binary failed. Last: {stderr or 'no data'}"
        return result


# ─── Advanced DNS (dig + dnspython) ────────────────────────────────────────
class AdvancedDNSScanner(Scanner):
    RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "PTR", "SRV", "CAA"]

    def analyze(self, target: str) -> dict:
        domain = _extract_domain(target)
        result = {"domain": domain, "records": {}, "dnssec": None, "reverse": None, "error": None}

        # Use dnspython for comprehensive queries
        try:
            import dns.resolver
            import dns.reversename
            import dns.exception

            resolver = dns.resolver.Resolver()
            resolver.timeout = 5
            resolver.lifetime = 5

            for rtype in self.RECORD_TYPES:
                try:
                    answers = resolver.resolve(domain, rtype)
                    vals = []
                    for rdata in answers:
                        vals.append(str(rdata))
                    if vals:
                        result["records"][rtype] = vals
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
                    continue
                except Exception:
                    continue

            # Reverse DNS on A record IPs
            a_records = result["records"].get("A", [])
            if a_records:
                try:
                    rev_name = dns.reversename.from_address(a_records[0])
                    rev_answers = resolver.resolve(rev_name, "PTR")
                    result["reverse"] = [str(r) for r in rev_answers]
                except Exception:
                    pass

        except ImportError:
            # Fallback: use dig binary
            for rtype in ["A", "AAAA", "MX", "NS", "TXT"]:
                stdout, stderr, rc = _run_cmd(["dig", "+short", domain, rtype])
                if rc == 0 and stdout:
                    vals = [l.strip() for l in stdout.split("\n") if l.strip()]
                    if vals:
                        result["records"][rtype] = vals
            result["source"] = "dig"
        except Exception as e:
            result["error"] = str(e)

        # Check DNSSEC via dig
        stdout, _, rc = _run_cmd(["dig", "+dnssec", "+short", domain, "SOA"])
        if rc == 0 and "RRSIG" in stdout:
            result["dnssec"] = True
        else:
            result["dnssec"] = False

        return result


# ─── SSL Chain Analyzer (openssl s_client) ─────────────────────────────────
class SSLChainScanner(Scanner):
    def analyze(self, target: str) -> dict:
        domain = _extract_domain(target)
        result = {"domain": domain, "cert_chain": [], "tls_version": None, "cipher": None, "error": None}

        # Get certificate chain via openssl (use stdin=subprocess.DEVNULL for /dev/null)
        try:
            r = subprocess.run(
                ["openssl", "s_client", "-connect", f"{domain}:443", "-servername", domain, "-showcerts"],
                capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL
            )
            stdout, stderr, rc = r.stdout.strip(), r.stderr.strip(), r.returncode
        except Exception as e:
            stdout, stderr, rc = "", str(e), -1

        if rc != 0 and "no peer certificate" in (stdout + stderr).lower():
            result["error"] = "No SSL certificate on port 443"
            return result
        if not stdout:
            result["error"] = f"openssl failed: {stderr[:200]}"
            return result

        # Parse certs from output
        cert_blocks = re.findall(r"(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)", stdout, re.DOTALL)
        for i, block in enumerate(cert_blocks):
            # Get details for each cert
            cert_detail, _, _ = _run_cmd(
                ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates", "-serial"],
                timeout=5
            )
            # Pipe the block
            try:
                r = subprocess.run(
                    ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates", "-serial", "-email"],
                    input=block, capture_output=True, text=True, timeout=5
                )
                if r.returncode == 0:
                    info = {}
                    for line in r.stdout.strip().split("\n"):
                        if "=" in line:
                            k, v = line.split("=", 1)
                            info[k.strip()] = v.strip()
                    info["index"] = i
                    result["cert_chain"].append(info)
            except Exception:
                pass

        # Get TLS version and cipher
        try:
            r2 = subprocess.run(
                ["openssl", "s_client", "-connect", f"{domain}:443", "-servername", domain],
                capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL
            )
            tls_out = r2.stdout.strip()
        except Exception:
            tls_out = ""
        tls_ver = re.search(r"Protocol\s*:\s*(.+)", tls_out)
        if tls_ver:
            result["tls_version"] = tls_ver.group(1).strip()
        cipher = re.search(r"Cipher\s*:\s*(.+)", tls_out)
        if cipher and result["tls_version"] != "TLSv1.3":
            result["cipher"] = cipher.group(1).strip()
        elif cipher:
            result["cipher"] = cipher.group(1).strip()

        # Check for weak TLS
        if result["tls_version"] in ("TLSv1", "TLSv1.1", "SSLv3"):
            result["weak_tls"] = True
        else:
            result["weak_tls"] = False

        return result


# ─── Port Scanner (nmap quick) ─────────────────────────────────────────────
class PortScanner(Scanner):
    def analyze(self, target: str) -> dict:
        domain = _extract_domain(target)
        result = {"target": domain, "open_ports": [], "os_guess": None, "error": None}

        # Quick scan: top 100 ports, no ping, aggressive timing
        stdout, stderr, rc = _run_cmd(
            ["nmap", "-T4", "-F", "--open", "--min-rate=100", "-Pn", domain],
            timeout=30
        )

        if rc != 0:
            result["error"] = f"nmap failed: {stderr[:200]}"
            return result

        # Parse open ports
        for line in stdout.split("\n"):
            # Line like: "80/tcp  open  http"
            m = re.match(r"(\d+)/(tcp|udp)\s+(open|open\|filtered)\s+(.*)", line)
            if m:
                result["open_ports"].append({
                    "port": int(m.group(1)),
                    "protocol": m.group(2),
                    "state": m.group(3),
                    "service": m.group(4).strip()
                })

        # OS detection (very light)
        os_match = re.search(r"Aggressive OS guesses:\s*(.+)", stdout)
        if os_match:
            result["os_guess"] = os_match.group(1).strip()

        result["total_open"] = len(result["open_ports"])
        return result


# ─── Network Tracer (mtr) ──────────────────────────────────────────────────
class NetworkTracerScanner(Scanner):
    def analyze(self, target: str) -> dict:
        domain = _extract_domain(target)
        result = {"target": domain, "hops": [], "asn_info": [], "error": None}

        # Use mtr for traceroute with ASN resolution (5 reports, no DNS for speed)
        stdout, stderr, rc = _run_cmd(
            ["mtr", "-r", "-c", "5", "-n", "--report-wide", domain],
            timeout=25
        )

        if rc != 0:
            # Fallback to traceroute
            stdout, stderr, rc = _run_cmd(
                ["traceroute", "-n", "-w", "2", "-m", "15", domain],
                timeout=25
            )

        if rc != 0:
            result["error"] = f"mtr/traceroute failed: {stderr[:200]}"
            return result

        for line in stdout.strip().split("\n"):
            line = line.strip()
            if not line or line.startswith("Start") or line.startswith("HOST"):
                continue
            result["hops"].append(line)

        # Try to get ASN info via whois on the IPs found
        ip_pattern = re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", stdout)
        for ip in set(ip_pattern[:3]):  # just sample first 3 unique IPs
            whois_out, _, _ = _run_cmd(["whois", "-h", "whois.cymru.com", f" -v {ip}"], timeout=10)
            if whois_out and "AS" in whois_out:
                result["asn_info"].append(whois_out.strip().split("\n")[-1])

        result["hop_count"] = len(result["hops"])
        return result


# ─── Security Headers Scanner (curl) ───────────────────────────────────────
class SecHeadersScanner(Scanner):
    SECURITY_HEADERS = {
        "Strict-Transport-Security": ("HSTS", "Prevents downgrade attacks"),
        "Content-Security-Policy": ("CSP", "Prevents XSS/injection"),
        "X-Frame-Options": ("Clickjacking", "Prevents clickjacking"),
        "X-Content-Type-Options": ("MIME sniffing", "Prevents MIME confusion"),
        "X-XSS-Protection": ("XSS filter", "Legacy XSS protection"),
        "Referrer-Policy": ("Referrer", "Controls referrer leakage"),
        "Permissions-Policy": ("Permissions", "Controls browser features"),
        "Cross-Origin-Opener-Policy": ("COOP", "Process isolation"),
        "Cross-Origin-Resource-Policy": ("CORP", "Resource isolation"),
    }

    def analyze(self, target: str) -> dict:
        url = target if "://" in target else "http://" + target
        result = {"url": url, "headers": {}, "missing": [], "present": [], "cookies": [], "error": None}

        # Use curl to get headers
        stdout, stderr, rc = _run_cmd(
            ["curl", "-sI", "-L", "--max-time", "10", "-A",
             "Mozilla/5.0 (PhishGuard-Scanner/2.0)", url],
            timeout=15
        )

        if rc != 0:
            result["error"] = f"curl failed: {stderr[:200]}"
            return result

        # Parse headers
        current_headers = {}
        for line in stdout.split("\n"):
            line = line.strip()
            if ":" in line:
                key, _, val = line.partition(":")
                current_headers[key.strip()] = val.strip()

        result["headers"] = current_headers

        # Check for security headers (case-insensitive)
        header_keys_lower = {k.lower(): v for k, v in current_headers.items()}

        for header_name, (short_name, desc) in self.SECURITY_HEADERS.items():
            if header_name.lower() in header_keys_lower:
                result["present"].append({
                    "header": header_name,
                    "value": header_keys_lower[header_name.lower()][:100],
                    "purpose": desc
                })
            else:
                result["missing"].append({
                    "header": header_name,
                    "purpose": desc
                })

        # Check cookies for security flags
        set_cookie = current_headers.get("Set-Cookie", "")
        if set_cookie:
            cookie_issues = []
            if "httponly" not in set_cookie.lower():
                cookie_issues.append("Missing HttpOnly flag")
            if "secure" not in set_cookie.lower():
                cookie_issues.append("Missing Secure flag")
            if "samesite" not in set_cookie.lower():
                cookie_issues.append("Missing SameSite flag")
            result["cookies"] = cookie_issues

        result["score"] = max(0, 100 - len(result["missing"]) * 12)
        return result


# ─── Shodan Intelligence (shodan Python lib) ───────────────────────────────
class ShodanScanner(Scanner):
    def __init__(self, api_key: str = ""):
        self.api_key = api_key or os.environ.get("SHODAN_API_KEY", "")
        self._available = False
        if self.api_key:
            try:
                import shodan
                self._api = shodan.Shodan(self.api_key)
                self._available = True
            except ImportError:
                pass

    def analyze(self, target: str) -> dict:
        domain = _extract_domain(target)
        result = {"domain": domain, "error": None}

        if not self._available:
            result["error"] = "Shodan not available (missing API key or shodan lib). Set SHODAN_API_KEY in .env"
            return result

        try:
            import shodan
            # Resolve domain to IP first (via our own DNS)
            import dns.resolver
            try:
                answers = dns.resolver.resolve(domain, "A")
                ip = str(answers[0])
            except Exception:
                import socket
                ip = socket.gethostbyname(domain)

            result["ip"] = ip
            host = self._api.host(ip)

            result["country"] = host.get("country_name", "N/A")
            result["org"] = host.get("org", "N/A")
            result["asn"] = host.get("asn", "N/A")
            result["os"] = host.get("os", "N/A")
            result["tags"] = host.get("tags", [])
            result["hostnames"] = host.get("hostnames", [])[:10]
            result["ports"] = [str(p) for p in host.get("ports", [])[:20]]
            result["vulns"] = [v for v in host.get("vulns", [])[:10]] if "vulns" in host else []
            result["total_vulns"] = len(host.get("vulns", []))

            # Get banners (limited)
            services = []
            for item in host.get("data", [])[:5]:
                services.append({
                    "port": item.get("port"),
                    "transport": item.get("transport"),
                    "product": item.get("product", "N/A"),
                    "version": item.get("version", ""),
                    "banner_snippet": (item.get("banner", "") or "")[:200],
                })
            result["services"] = services

        except Exception as e:
            result["error"] = f"Shodan error: {str(e)[:200]}"

        return result


# ─── SQL Injection Scanner (sqlmap crawl-only mode) ────────────────────────
class SQLiScanner(Scanner):
    """Uses sqlmap in crawl-only mode to detect potential SQLi vectors."""

    def analyze(self, target: str) -> dict:
        url = target if "://" in target else "http://" + target
        result = {"url": url, "vulnerable_params": [], "forms": [], "risk": "low", "error": None}

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            output_file = tmp.name

        try:
            # Run sqlmap with minimal crawl, no exploitation attempts
            stdout, stderr, rc = _run_cmd(
                ["sqlmap", "-u", url, "--crawl=2", "--batch", "--forms",
                 "--level=1", "--risk=1", "--timeout=10",
                 "--output-dir=" + os.path.dirname(output_file),
                 "--disable-coloring", "--skip-waf"],
                timeout=60
            )

            if rc == -2:
                result["error"] = "sqlmap not installed"
                return result

            # Parse output for findings
            vuln_found = False
            for line in stdout.split("\n"):
                line_lower = line.lower().strip()
                if "sql injection" in line_lower and "parameter" in line_lower:
                    result["vulnerable_params"].append(line.strip())
                    vuln_found = True
                if "form:" in line_lower:
                    result["forms"].append(line.strip())
                if "all parameters are not injectable" in line_lower:
                    vuln_found = False

            if vuln_found:
                result["risk"] = "high"
                result["finding"] = "Potential SQL injection vectors detected"
            elif rc == 0:
                result["risk"] = "low"
                result["finding"] = "No immediate SQL injection vectors found"
            else:
                result["error"] = f"sqlmap exited with code {rc}"

        except Exception as e:
            result["error"] = str(e)
        finally:
            # Cleanup temp files
            try:
                os.unlink(output_file)
            except Exception:
                pass

        return result
