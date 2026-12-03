#!/usr/bin/env python3
"""
cve_watcher.py - Pull new/updated CVEs and security advisories from public sources,
enrich them with exploit/SSVC/PoC intelligence, and rate them across four key
risk dimensions:
  • Exploitation     (Exploitation indicators: KEV, Ransomware, EUVD, SSVC, PoC, EPSS)
  • Reachability     (Attack surface / exposure from CVSS vector & SSVC Automatable)
  • Criticality      (Technical criticality from CVSS, CIA impact, SSVC Impact, CWE)
  • Business Process (Business process / IT-landscape impact & CIA relevance)

Sources:
  1. NVD    (National Vulnerability Database) API 2.0
  2. CISA KEV (Known Exploited Vulnerabilities catalog)
  3. GHSA   (GitHub Security Advisories — npm, pip, Go, Maven, NuGet, etc.)
  4. BSI / CERT-Bund (WID Kurzinformationen — wid.cert-bund.de/portal/wid/kurzinformationen)
  5. EUVD   (ENISA European Vulnerability Database — latest & actively exploited)
  6. CIRCL  (CIRCL Vulnerability-Lookup — aggregated CVE v5 / CNA / ADP feed)

Enrichments (applied across all collected advisories):
  • EPSS (FIRST.org) — 30-day exploitation probability & percentile
  • CISA KEV cross-check — flags active exploitation & ransomware use on any source
  • CVE.org / CISA Vulnrichment (cveawg.mitre.org) — SSVC, CVSS vector, CWE, exploit tags
  • PoC-in-GitHub (nomi-sec) — public Proof-of-Concept exploit repositories

Usage (CLI):
    python3 cve_watcher.py --hours 24 --skip-incomplete --skip-low --out result.json

Usage (Python):
    from cve_watcher import collect_cves, get_cves_json

    cves = collect_cves(hours=24, skip_incomplete=True, skip_low=True)       # list[dict]
    cve_json = get_cves_json(hours=24, skip_incomplete=True, skip_low=True)  # JSON str
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import html
import http.client
import io
import json
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile
import threading
import time
from typing import Optional
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

# --------------------------------------------------------------------------- #
# Constants & Mappings
# --------------------------------------------------------------------------- #

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
RATING_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
SCORE_TO_RATING = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "UNKNOWN"}

# BSI uses German risk classifications; map them to standard levels
BSI_SEVERITY_MAP = {
    "kritisch":   "CRITICAL",
    "hoch":       "HIGH",
    "mittel":     "MEDIUM",
    "niedrig":    "LOW",
    "gering":     "LOW",
    "informativ": "LOW",
}

_GHSA_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high":     "HIGH",
    "medium":   "MEDIUM",
    "moderate": "MEDIUM",
    "low":      "LOW",
}

# High-impact CWEs for technical criticality context
HIGH_IMPACT_CWES = {
    "CWE-78":  "OS Command Injection",
    "CWE-77":  "Command Injection",
    "CWE-94":  "Code Injection / RCE",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-287": "Improper Authentication",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-89":  "SQL Injection",
    "CWE-22":  "Path Traversal",
    "CWE-434": "Unrestricted File Upload",
    "CWE-787": "Out-of-bounds Write",
    "CWE-416": "Use After Free",
    "CWE-119": "Memory Corruption / Buffer Overflow",
    "CWE-120": "Buffer Overflow",
    "CWE-122": "Heap-based Buffer Overflow",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-269": "Improper Privilege Management",
    "CWE-863": "Incorrect Authorization",
    "CWE-798": "Hard-coded Credentials",
    "CWE-79":  "Cross-Site Scripting (XSS)",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-200": "Information Exposure",
}

# Business process classification rules: (rating_level, category_label, keywords)
BUSINESS_PROCESS_RULES = [
    (
        "CRITICAL",
        "Identity, Access & Perimeter Security (IAM / VPN / Firewall)",
        [
            "active directory", "entra", "okta", "keycloak", "ldap", "kerberos",
            "saml", "oauth", "sso", "radius", "iam", "openssh", "openssl",
            "firewall", "fortinet", "fortios", "fortigate", "palo alto", "pan-os",
            "cisco asa", "cisco ios", "cisco anyconnect", "ivanti", "pulse secure",
            "citrix netscaler", "citrix adc", "sonicwall", "checkpoint", "juniper",
            "sophos", "zscaler", "vpn", "wireguard", "openvpn", "f5 big-ip",
            "mikrotik", "pfsense", "opnsense", "cyberark", "vault",
        ],
    ),
    (
        "CRITICAL",
        "Core Infrastructure, ERP, Databases & Virtualization",
        [
            "sap ", "s/4hana", "netweaver", "oracle database", "oracle ", "sql server",
            "mssql", "postgresql", "mysql", "mariadb", "mongodb", "vmware", "esxi",
            "vcenter", "vsphere", "hyper-v", "proxmox", "kubernetes", "k8s",
            "openshift", "docker", "containerd", "windows server", "linux kernel",
            "red hat enterprise", "rhel", "ubuntu", "debian", "suse", "exchange",
            "mainframe", "ibm db2", "dynamics 365", "salesforce", "servicenow",
            "workday", "veeam", "backup", "citrix", "scada", "siemens", "ics", "plc",
        ],
    ),
    (
        "HIGH",
        "Web, API & Network Services (Customer & Integration Facing)",
        [
            "nginx", "apache http", "httpd", "tomcat", "iis", "haproxy", "envoy",
            "traefik", "caddy", "cloudflare", "akamai", "kong", "api gateway",
            "load balancer", "dns", "bind", "unbound", "proxy", "squid", "varnish",
            "graphql", "rest api", "reverse proxy", "webserver", "web server",
        ],
    ),
    (
        "HIGH",
        "Data, Integration & DevOps Platforms (ETL / CI-CD / Monitoring)",
        [
            "airflow", "kafka", "spark", "hadoop", "databricks", "snowflake",
            "jenkins", "gitlab", "github", "bitbucket", "azure devops", "argo",
            "terraform", "ansible", "puppet", "chef", "rabbitmq", "activemq",
            "redis", "elasticsearch", "opensearch", "kibana", "splunk", "grafana",
            "prometheus", "zabbix", "nagios", "datadog", "artifactory", "nexus",
            "harbor", "sonarqube",
        ],
    ),
    (
        "MEDIUM",
        "Collaboration, Workplace & Content Management",
        [
            "microsoft 365", "office", "outlook", "teams", "sharepoint", "zoom",
            "slack", "webex", "confluence", "jira", "atlassian", "wordpress",
            "drupal", "joomla", "typo3", "magento", "shopify", "chrome", "chromium",
            "firefox", "safari", "edge", "adobe", "acrobat", "pdf", "libreoffice",
            "android", "ios", "macos", "windows 10", "windows 11",
        ],
    ),
    (
        "MEDIUM",
        "Application Libraries & Software Supply Chain",
        [
            "npm", "pip", "pypi", "maven", "nuget", "rubygems", "composer", "cargo",
            "go ", "golang", "spring", "django", "flask", "fastapi", "express",
            "react", "angular", "vue", "next.js", "nextjs", "lodash", "jackson",
            "log4j", "netty", "struts", "hibernate", "rails", "laravel", "symfony",
            "jquery", "axios", "urllib", "requests", "pillow", "cryptography",
            "protobuf", "grpc", "pytorch", "tensorflow",
        ],
    ),
]

_BUSINESS_PROCESS_PATTERNS = [
    (
        rating,
        category,
        [(kw.strip(), re.compile(rf"(?<!\w){re.escape(kw.strip())}(?!\w)")) for kw in keywords],
    )
    for rating, category, keywords in BUSINESS_PROCESS_RULES
]


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #

@dataclass
class AffectedProduct:
    """Software name + version information for a single affected component."""
    name: str
    vendor: str = ""
    versions: list = field(default_factory=list)   # e.g. ["< 2.4.1", "2.3.x"]

    def __str__(self) -> str:
        parts = []
        if self.vendor and self.vendor.lower() != self.name.lower():
            parts.append(self.vendor)
        parts.append(self.name)
        label = "/".join(parts)
        if self.versions:
            label += f" ({', '.join(self.versions[:3])})"
        return label


@dataclass
class RiskAssessment:
    """Structured 4-dimension risk rating."""
    # 1. Exploitation indicators
    exploitation_rating: str = "UNKNOWN"
    exploitation_details: str = ""
    # 2. Reachability / exposure
    reachability_rating: str = "UNKNOWN"
    reachability_details: str = ""
    # 3. Technical criticality
    criticality_rating: str = "UNKNOWN"
    criticality_details: str = ""
    # 4. Business process impact
    business_process_rating: str = "UNKNOWN"
    business_process_category: str = "Unassigned"
    business_process_details: str = ""
    # Composite overall rating
    overall_rating: str = "UNKNOWN"
    overall_score: float = 0.0   # 0.0 - 4.0 weighted score


@dataclass
class Advisory:
    """Normalised security advisory record."""
    cve_id: str                                      # primary CVE ID (or advisory ID)
    source: str                                      # primary source label
    sources: list = field(default_factory=list)      # all sources reporting this CVE
    severity: str = "UNKNOWN"
    description: str = ""
    published: Optional[str] = None                  # initial publish timestamp
    last_updated: Optional[str] = None               # last modified / updated timestamp
    url: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cwes: list = field(default_factory=list)         # list[str] e.g. ["CWE-89"]
    epss_score: Optional[float] = None               # 0-1 probability (FIRST EPSS)
    epss_percentile: Optional[float] = None          # 0-1 percentile rank
    # Exploitation intelligence
    in_kev: bool = False
    ransomware_use: Optional[str] = None             # "Known" | "Unknown" | None
    kev_due_date: Optional[str] = None
    euvd_exploited: bool = False
    ssvc_exploitation: Optional[str] = None          # "active" | "poc" | "none"
    ssvc_automatable: Optional[str] = None           # "yes" | "no"
    ssvc_technical_impact: Optional[str] = None      # "total" | "partial"
    poc_urls: list = field(default_factory=list)     # PoC-in-GitHub URLs
    exploit_refs: list = field(default_factory=list) # exploit-tagged references
    # Affected components & links
    affected: list = field(default_factory=list)     # list[AffectedProduct]
    references: list = field(default_factory=list)   # list[str]
    related_cves: list = field(default_factory=list) # additional CVE IDs (e.g. BSI)
    # 4-dimension risk rating
    risk: RiskAssessment = field(default_factory=RiskAssessment)

    def __post_init__(self):
        if not self.sources and self.source:
            self.sources = [self.source]

    @property
    def sort_key(self):
        return (
            RATING_ORDER.get(self.risk.overall_rating, 0),
            self.risk.overall_score,
            1 if (self.in_kev or self.euvd_exploited or self.ssvc_exploitation == "active") else 0,
            SEVERITY_ORDER.get(self.severity, 0),
            self.epss_score or 0.0,
            self.cvss_score or 0.0,
        )


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #

UA = "cve-watcher/2.0 (+local security monitoring)"
TIMEOUT = 30


def _http_request_with_headers(
    req: urllib.request.Request, retries: int = 3, timeout: int = TIMEOUT
) -> tuple[bytes, dict]:
    """Execute a request with retry/backoff; returns (body_bytes, headers_dict)."""
    last_err = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read(), {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as err:
            # Do not retry client errors except 408 Request Timeout and 429 Too Many Requests
            if err.code in (400, 401, 403, 404, 410, 422):
                raise RuntimeError(f"{err.code} {err.reason}: {req.full_url}") from err
            last_err = err
            if attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as err:
            last_err = err
            if attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"{req.get_method()} {req.full_url} failed: {last_err}")


def _http_request(req: urllib.request.Request, retries: int = 3, timeout: int = TIMEOUT) -> bytes:
    """Execute a request with retry/backoff; raises RuntimeError on failure."""
    raw, _ = _http_request_with_headers(req, retries=retries, timeout=timeout)
    return raw


def _http_get_json_with_headers(
    url: str, headers: Optional[dict] = None, retries: int = 3, timeout: int = TIMEOUT
) -> tuple[object, dict]:
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    raw, resp_headers = _http_request_with_headers(req, retries=retries, timeout=timeout)
    try:
        return json.loads(raw.decode("utf-8")), resp_headers
    except json.JSONDecodeError as err:
        raise RuntimeError(f"JSON parse error for {url}: {err}") from err


def http_get_json(url: str, headers: Optional[dict] = None,
                  retries: int = 3, timeout: int = TIMEOUT):
    data, _ = _http_get_json_with_headers(url, headers=headers, retries=retries, timeout=timeout)
    return data


def _severity_from_cvss(score: Optional[float]) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


_EN_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_EUVD_DT_RE = re.compile(
    r"^([A-Za-z]{3})\s+(\d{1,2}),\s+(\d{4}),\s+(\d{1,2}):(\d{2}):(\d{2})\s+(AM|PM)$",
    re.IGNORECASE,
)


def _parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    s = value.strip()
    # Handle common formats: ISO-8601, "YYYY-MM-DD", EUVD "Nov 27, 2026, 4:27:10 PM"
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        pass
    # Locale-independent parse for EUVD English month timestamps
    m = _EUVD_DT_RE.match(s)
    if m:
        month = _EN_MONTHS.get(m.group(1).lower())
        if month:
            day, year = int(m.group(2)), int(m.group(3))
            hour, minute, second = int(m.group(4)), int(m.group(5)), int(m.group(6))
            ampm = m.group(7).upper()
            if 1 <= hour <= 12:
                if ampm == "PM" and hour != 12:
                    hour += 12
                elif ampm == "AM" and hour == 12:
                    hour = 0
                try:
                    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
                except ValueError:
                    return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _dedup_list(items: list) -> list:
    seen = set()
    out = []
    for x in items:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


# --------------------------------------------------------------------------- #
# Local Raw Source JSON Cache & Diffing
# --------------------------------------------------------------------------- #

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent / ".cve_cache"
_CACHE_LOCK = threading.Lock()


def _canonical_json(obj: object) -> str:
    """Return a deterministic compact JSON string for content diffing."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _write_json_atomic(payload: object, target: Path) -> None:
    """Write JSON atomically to `target`, creating parent directories as needed."""
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent, delete=False) as fh:
            temporary = Path(fh.name)
            json.dump(payload, fh, indent=2, ensure_ascii=False, allow_nan=False)
            fh.write("\n")
        temporary.replace(target)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _load_cached_json(path: Path) -> object:
    """Load a local cached source JSON file, returning None if missing or unreadable."""
    if not path.exists():
        return None
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None


def clear_source_cache(cache_dir: Optional[Path] = None) -> int:
    """Remove all locally cached raw source JSON files in `cache_dir`."""
    target_dir = Path(cache_dir) if cache_dir is not None else DEFAULT_CACHE_DIR
    if not target_dir.exists():
        return 0
    removed = 0
    for json_file in target_dir.glob("*.json"):
        try:
            json_file.unlink()
            removed += 1
        except OSError:
            continue
    return removed


def _diff_and_update_source(
    cache_dir: Optional[Path],
    source_name: str,
    remote_payload: object,
    items_getter,
    item_key_fn,
    rebuild_payload_fn=None,
) -> list:
    """
    Compare newly downloaded raw source JSON against the local copy in `cache_dir`.

    - Maintains the original source JSON structure on disk (`<cache_dir>/<source_name>.json`),
      merging newly downloaded items into previously stored ones.
    - Returns ONLY the raw items that are new or whose raw JSON changed since the last run.
    - When `cache_dir` is None, returns all remote items unchanged without touching disk.
    """
    remote_items = list(items_getter(remote_payload) or [])
    if cache_dir is None:
        return remote_items

    cache_path = Path(cache_dir) / f"{source_name}.json"
    with _CACHE_LOCK:
        local_payload = _load_cached_json(cache_path)
        local_items = list(items_getter(local_payload) or []) if local_payload is not None else []

        local_sigs: dict[str, str] = {}
        merged_by_key: dict[str, object] = {}
        unkeyed_local: list = []
        for item in local_items:
            key = item_key_fn(item) if isinstance(item, dict) else None
            if key:
                local_sigs[key] = _canonical_json(item)
                merged_by_key[key] = item
            else:
                unkeyed_local.append(item)

        new_items: list = []
        unkeyed_remote: list = []
        for item in remote_items:
            key = item_key_fn(item) if isinstance(item, dict) else None
            if not key:
                new_items.append(item)
                unkeyed_remote.append(item)
                continue
            sig = _canonical_json(item)
            if key not in local_sigs or local_sigs[key] != sig:
                new_items.append(item)
            merged_by_key[key] = item

        merged_items = list(merged_by_key.values()) + unkeyed_local + unkeyed_remote
        if rebuild_payload_fn is not None:
            updated_payload = rebuild_payload_fn(remote_payload, merged_items)
        else:
            updated_payload = merged_items
        _write_json_atomic(updated_payload, cache_path)

    return new_items


# --------------------------------------------------------------------------- #
# Source 1: NVD API 2.0
# --------------------------------------------------------------------------- #

def _split_cpe23(criteria: str) -> list[str]:
    """Split a CPE 2.3 string on unescaped colons."""
    parts: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in criteria:
        if escaped:
            buf.append("\\" + ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if escaped:
        buf.append("\\")
    parts.append("".join(buf))
    return parts


def _unescape_cpe_part(raw: str) -> str:
    """Unescape CPE 2.3 backslash escapes and turn underscores into spaces."""
    return re.sub(r"\\(.)", r"\1", raw).replace("_", " ").strip()


def _parse_nvd_products(cve: dict) -> list:
    """Extract affected software + version ranges from NVD CPE / version data."""
    products: list[AffectedProduct] = []
    by_key: dict[tuple[str, str], AffectedProduct] = {}

    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                # Skip non-vulnerable platform/context CPEs (e.g. "running on OS X")
                if match.get("vulnerable") is False:
                    continue
                criteria = match.get("criteria", "")
                parts = _split_cpe23(criteria)
                if len(parts) < 6:
                    continue
                raw_vendor = parts[3]
                raw_product = parts[4]
                if not raw_product or raw_product in ("*", "-"):
                    continue
                vendor = "" if raw_vendor in ("", "*", "-") else _unescape_cpe_part(raw_vendor).title()
                product = _unescape_cpe_part(raw_product).title()
                version = _unescape_cpe_part(parts[5]) if parts[5] not in ("*", "-") else parts[5]
                key = (vendor.lower(), product.lower())
                ver_range = _nvd_version_range(match, version)
                if key in by_key:
                    existing = by_key[key]
                    if ver_range and ver_range not in existing.versions:
                        existing.versions.append(ver_range)
                    continue
                prod_obj = AffectedProduct(
                    name=product,
                    vendor=vendor,
                    versions=[ver_range] if ver_range else [],
                )
                by_key[key] = prod_obj
                products.append(prod_obj)
    return products


def _nvd_version_range(match: dict, version_field: str) -> Optional[str]:
    """Build a human-readable version range string from an NVD CPE match node."""
    start_incl = match.get("versionStartIncluding")
    start_excl = match.get("versionStartExcluding")
    end_incl   = match.get("versionEndIncluding")
    end_excl   = match.get("versionEndExcluding")

    low = f">= {start_incl}" if start_incl else (f"> {start_excl}" if start_excl else None)
    if end_excl:
        return f"{low + ', ' if low else ''}< {end_excl}"
    if end_incl:
        return f"{low + ', ' if low else ''}<= {end_incl}"
    if low:
        return low
    if version_field and version_field not in ("*", "-"):
        return f"= {version_field}"
    return None


def fetch_nvd(hours: int, results_per_page: int = 50,
              api_key: Optional[str] = None,
              cache_dir: Optional[Path] = None) -> list:
    """Fetch recent CVEs modified within the last `hours` from NVD."""
    now   = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)
    mod_start = start.strftime("%Y-%m-%dT%H:%M:%S.000")
    mod_end   = now.strftime("%Y-%m-%dT%H:%M:%S.000")
    per_page  = max(1, min(results_per_page, 2000))
    url = (
        "https://services.nvd.nist.gov/rest/json/cves/2.0"
        f"?lastModStartDate={mod_start}&lastModEndDate={mod_end}"
        f"&resultsPerPage={per_page}"
    )
    headers = {"apiKey": api_key} if api_key else None
    data = http_get_json(url, headers=headers)

    def _rebuild_nvd(remote: object, items: list) -> dict:
        base = dict(remote) if isinstance(remote, dict) else {}
        base["vulnerabilities"] = items
        base["totalResults"] = len(items)
        return base

    vulns = _diff_and_update_source(
        cache_dir,
        "nvd",
        data,
        items_getter=lambda d: d.get("vulnerabilities", []) if isinstance(d, dict) else [],
        item_key_fn=lambda v: (v.get("cve") or {}).get("id"),
        rebuild_payload_fn=_rebuild_nvd,
    )

    advisories = []
    for vuln in vulns:
        cve    = vuln.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        # Full English description
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = html.unescape(d.get("value", ""))
                break

        # CVSS severity / score / vector — prefer 4.0 → 3.1 → 3.0 → 2.0 (Primary first)
        severity, score, vector = "UNKNOWN", None, None
        for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metrics = cve.get("metrics", {}).get(metric_key)
            if metrics:
                chosen = next((x for x in metrics if x.get("type") == "Primary"), metrics[0])
                m = chosen.get("cvssData", {})
                score    = m.get("baseScore")
                vector   = m.get("vectorString")
                severity = (
                    m.get("baseSeverity")
                    or chosen.get("baseSeverity")
                    or _severity_from_cvss(score)
                ).upper()
                break

        # CWEs
        cwes = []
        for w in cve.get("weaknesses", []):
            for wd in w.get("description", []):
                val = wd.get("value", "")
                if val.startswith("CWE-"):
                    cwes.append(val)

        # References & exploit-tagged references
        refs = []
        exploit_refs = []
        for r in cve.get("references", []):
            r_url = r.get("url")
            if not r_url:
                continue
            refs.append(r_url)
            tags = [t.lower() for t in r.get("tags", [])]
            if "exploit" in tags:
                exploit_refs.append(r_url)

        advisories.append(Advisory(
            cve_id=cve_id,
            source="NVD",
            severity=severity,
            description=desc,
            published=cve.get("published"),
            last_updated=cve.get("lastModified") or cve.get("published"),
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            cvss_score=score,
            cvss_vector=vector,
            cwes=_dedup_list(cwes),
            exploit_refs=_dedup_list(exploit_refs)[:5],
            affected=_parse_nvd_products(cve),
            references=_dedup_list(refs)[:5],
        ))
    return advisories


# --------------------------------------------------------------------------- #
# Source 2: CISA KEV catalog
# --------------------------------------------------------------------------- #

_KEV_CACHE: Optional[dict] = None
_KEV_CACHE_AT: float = 0.0
_KEV_CACHE_TTL: float = 900.0  # 15 minutes
_KEV_LOCK = threading.Lock()
_KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def _get_kev_catalog(force_refresh: bool = False) -> dict:
    """Download and cache the full CISA KEV JSON feed with a short TTL."""
    global _KEV_CACHE, _KEV_CACHE_AT
    with _KEV_LOCK:
        now = time.monotonic()
        if force_refresh or _KEV_CACHE is None or (now - _KEV_CACHE_AT) > _KEV_CACHE_TTL:
            url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            _KEV_CACHE = http_get_json(url)
            _KEV_CACHE_AT = now
        return _KEV_CACHE


def fetch_kev(hours: int = 0, cache_dir: Optional[Path] = None) -> list:
    """
    Fetch the CISA Known Exploited Vulnerabilities catalog.
    When `hours` > 0, only entries added within that window are returned.
    Pass hours=0 to return the full catalog.
    """
    data = _get_kev_catalog()

    def _rebuild_kev(remote: object, items: list) -> dict:
        base = dict(remote) if isinstance(remote, dict) else {}
        base["vulnerabilities"] = items
        base["count"] = len(items)
        return base

    vulns = _diff_and_update_source(
        cache_dir,
        "kev",
        data,
        items_getter=lambda d: d.get("vulnerabilities", []) if isinstance(d, dict) else [],
        item_key_fn=lambda v: v.get("cveID"),
        rebuild_payload_fn=_rebuild_kev,
    )
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)) if hours > 0 else None

    advisories = []
    for v in vulns:
        if cutoff:
            date_raw = (v.get("dateAdded") or "").strip()
            added_dt = _parse_iso_dt(date_raw)
            if not added_dt:
                continue
            # KEV dateAdded is YYYY-MM-DD (no time component); compare at date granularity
            # so entries added today/within the window aren't dropped as 00:00:00 UTC.
            if len(date_raw) == 10:
                if added_dt.date() < cutoff.date():
                    continue
            elif added_dt < cutoff:
                continue

        vendor  = (v.get("vendorProject") or "").strip()
        product = (v.get("product") or "").strip()
        notes   = v.get("notes", "")
        refs    = [u.strip() for u in notes.split(";") if u.strip().startswith("http")]

        advisories.append(Advisory(
            cve_id=v.get("cveID", "UNKNOWN"),
            source="CISA-KEV",
            severity="CRITICAL",   # confirmed in-the-wild exploitation
            description=v.get("shortDescription", ""),
            published=v.get("dateAdded"),
            last_updated=v.get("dateAdded"),   # KEV has no per-CVE last-modified field
            url=_KEV_CATALOG_URL,
            cwes=[c for c in v.get("cwes", []) if isinstance(c, str) and c.startswith("CWE-")],
            in_kev=True,
            ransomware_use=v.get("knownRansomwareCampaignUse"),
            kev_due_date=v.get("dueDate"),
            affected=[AffectedProduct(name=product, vendor=vendor)] if product else [],
            references=_dedup_list(refs)[:5],
        ))
    return advisories


# --------------------------------------------------------------------------- #
# Source 3: GitHub Security Advisories (GHSA)
# --------------------------------------------------------------------------- #

def _parse_ghsa_affected(advisory: dict) -> list:
    """Parse GHSA vulnerability entries into AffectedProduct objects."""
    products: list[AffectedProduct] = []
    by_key: dict[tuple[str, str], AffectedProduct] = {}
    for vuln in advisory.get("vulnerabilities", []):
        pkg = vuln.get("package") or {}
        name = (pkg.get("name") or "").strip()
        eco  = (pkg.get("ecosystem") or "").strip()
        if not name or name == "?":
            continue
        ver_range = (vuln.get("vulnerable_version_range") or "").strip()
        patched   = (vuln.get("patched_versions") or "").strip()

        versions: list[str] = []
        if ver_range:
            versions.append(ver_range)
        if patched:
            versions.append(f"fixed: {patched}")

        key = (eco.lower(), name.lower())
        if key in by_key:
            existing = by_key[key]
            for ver in versions:
                if ver not in existing.versions:
                    existing.versions.append(ver)
            continue
        prod_obj = AffectedProduct(name=name, vendor=eco, versions=versions)
        by_key[key] = prod_obj
        products.append(prod_obj)
    return products


def _extract_next_link(link_header: str) -> Optional[str]:
    """Parse RFC 5988 Link header and return the URL for rel=\"next\", if any."""
    if not link_header:
        return None
    m = re.search(r'<([^>]+)>;\s*rel="next"', link_header)
    return m.group(1) if m else None


def fetch_ghsa(hours: int, ecosystem: Optional[str] = None, limit: int = 50,
               token: Optional[str] = None,
               cache_dir: Optional[Path] = None) -> list:
    """
    Fetch recent GitHub Security Advisories updated within the last `hours`.
    Optionally filter by ecosystem (e.g. pip, npm, go, maven, nuget, rubygems).
    """
    cutoff_dt = datetime.now(timezone.utc) - timedelta(hours=hours)
    upd_start = cutoff_dt.strftime("%Y-%m-%d")
    upd_end   = (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%d")
    per_page = max(1, min(limit, 100))
    raw_entries: list[dict] = []
    seen_ghsa: set[str] = set()

    hdrs: dict[str, str] = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        hdrs["Authorization"] = f"Bearer {token}"

    params = (
        f"per_page={per_page}"
        f"&sort=updated&direction=desc"
        f"&updated={upd_start}..{upd_end}"
    )
    if ecosystem:
        params += f"&ecosystem={urllib.parse.quote(ecosystem)}"
    next_url: Optional[str] = f"https://api.github.com/advisories?{params}"

    while next_url and len(raw_entries) < limit:
        try:
            data, resp_headers = _http_get_json_with_headers(next_url, headers=hdrs)
        except RuntimeError:
            break

        if not isinstance(data, list) or not data:
            break

        added_on_page = 0
        for entry in data:
            if len(raw_entries) >= limit:
                break
            if not isinstance(entry, dict):
                continue
            ghsa_id = entry.get("ghsa_id", "UNKNOWN")
            if ghsa_id != "UNKNOWN" and ghsa_id in seen_ghsa:
                continue
            seen_ghsa.add(ghsa_id)

            published_at = entry.get("published_at")
            last_updated = entry.get("updated_at") or published_at or ""
            upd_dt = _parse_iso_dt(last_updated)
            if upd_dt and upd_dt < cutoff_dt:
                continue

            raw_entries.append(entry)
            added_on_page += 1

        if added_on_page == 0 or len(data) < per_page:
            break
        next_url = _extract_next_link(resp_headers.get("link", ""))

    cache_name = f"ghsa_{ecosystem.lower()}" if ecosystem else "ghsa"
    new_entries = _diff_and_update_source(
        cache_dir,
        cache_name,
        raw_entries,
        items_getter=lambda d: d if isinstance(d, list) else [],
        item_key_fn=lambda e: e.get("ghsa_id") or e.get("cve_id"),
    )

    advisories: list[Advisory] = []
    for entry in new_entries:
        ghsa_id      = entry.get("ghsa_id", "UNKNOWN")
        published_at = entry.get("published_at")
        last_updated = entry.get("updated_at") or published_at or ""
        cve_id       = entry.get("cve_id") or ghsa_id
        sev_raw      = (entry.get("severity") or "unknown").lower()
        severity     = _GHSA_SEVERITY_MAP.get(sev_raw, "UNKNOWN")
        summary      = entry.get("summary", "")
        desc         = html.unescape(entry.get("description", "") or summary)
        refs         = [r for r in (entry.get("references") or []) if r]

        # Prefer cvss_severities (v4 -> v3) when available, else legacy cvss
        cvss_score: Optional[float] = None
        cvss_vector: Optional[str] = None
        cvss_sevs = entry.get("cvss_severities") or {}
        if isinstance(cvss_sevs, dict):
            for key in ("cvss_v4", "cvss_v3"):
                obj = cvss_sevs.get(key)
                if isinstance(obj, dict) and obj.get("score") is not None:
                    s_val = obj.get("score")
                    v_val = obj.get("vector_string")
                    if s_val or v_val:
                        cvss_score = float(s_val)
                        cvss_vector = v_val
                        break
        if cvss_score is None:
            cvss_obj = entry.get("cvss") or {}
            raw_score = cvss_obj.get("score")
            raw_vec = cvss_obj.get("vector_string")
            # GHSA uses score=0.0 with vector_string=None when no CVSS is assigned
            if raw_score is not None and (raw_score > 0 or raw_vec):
                cvss_score = float(raw_score)
                cvss_vector = raw_vec

        if severity == "UNKNOWN" and cvss_score is not None:
            severity = _severity_from_cvss(cvss_score)

        cwes = [
            c.get("cwe_id") for c in (entry.get("cwes") or [])
            if isinstance(c, dict) and c.get("cwe_id")
        ]

        advisories.append(Advisory(
            cve_id=cve_id,
            source="GHSA",
            severity=severity,
            description=desc,
            published=published_at,
            last_updated=last_updated,
            url=entry.get("html_url") or f"https://github.com/advisories/{ghsa_id}",
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cwes=_dedup_list(cwes),
            affected=_parse_ghsa_affected(entry),
            references=_dedup_list(refs)[:5],
            related_cves=[],
        ))

    return advisories


# --------------------------------------------------------------------------- #
# Source 4: BSI / CERT-Bund WID Kurzinformationen
# Portal: https://wid.cert-bund.de/portal/wid/kurzinformationen
# Machine-readable feeds backing the portal:
#   1. Official CSAF 2.0 feed: https://wid.cert-bund.de/.well-known/csaf/white/changes.csv
#   2. Fallback RSS feed:      https://wid.cert-bund.de/content/public/securityAdvisory/rss
# --------------------------------------------------------------------------- #

_BSI_CSAF_BASE = "https://wid.cert-bund.de/.well-known/csaf/white"
_BSI_KURZINFO_URL = "https://wid.cert-bund.de/portal/wid/kurzinformationen"
_BSI_RSS_URL = "https://wid.cert-bund.de/content/public/securityAdvisory/rss"


def _http_get_text(url: str, retries: int = 2, timeout: int = TIMEOUT) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    raw = _http_request(req, retries=retries, timeout=timeout)
    return raw.decode("utf-8", errors="replace")


def _extract_csaf_products(product_tree: dict) -> list:
    """Recursively extract vendor/product names from a CSAF 2.0 product_tree."""
    products: list[AffectedProduct] = []
    seen: set[tuple[str, str]] = set()

    def _walk(branches: list, current_vendor: str = ""):
        for b in branches or []:
            if not isinstance(b, dict):
                continue
            cat = (b.get("category") or "").lower()
            name = (b.get("name") or "").strip()
            vendor = name if cat == "vendor" else current_vendor
            if cat in ("product_name", "product_family") and name:
                key = (vendor.lower(), name.lower())
                if key not in seen:
                    seen.add(key)
                    products.append(AffectedProduct(name=name, vendor=vendor))
            if b.get("branches"):
                _walk(b["branches"], vendor)

    _walk(product_tree.get("branches") or [])
    return products[:8]


def _parse_bsi_csaf(doc: dict) -> Optional[Advisory]:
    """Parse a BSI WID Kurzinformation CSAF 2.0 JSON document into an Advisory."""
    meta = doc.get("document") or {}
    tracking = meta.get("tracking") or {}
    wid_id = tracking.get("id") or ""
    title = (meta.get("title") or "").strip()

    # Combine title with summary note if present
    summary_parts = [title] if title else []
    for note in meta.get("notes") or []:
        if isinstance(note, dict) and note.get("category") in ("summary", "general", "description"):
            txt = (note.get("text") or "").strip()
            if txt and txt not in summary_parts:
                summary_parts.append(txt)
                break
    description = " — ".join(summary_parts)

    # Extract CVEs, highest CVSS score/vector, and CWEs across vulnerabilities
    cves: list[str] = []
    cwes: list[str] = []
    best_score: Optional[float] = None
    best_vector: Optional[str] = None
    best_sev = "UNKNOWN"

    for v in doc.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        cve = v.get("cve")
        if isinstance(cve, str) and cve.startswith("CVE-"):
            cves.append(cve)
        cwe_obj = v.get("cwe") or {}
        if isinstance(cwe_obj, dict) and str(cwe_obj.get("id", "")).startswith("CWE-"):
            cwes.append(cwe_obj["id"])
        for sc in v.get("scores") or []:
            if not isinstance(sc, dict):
                continue
            for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
                cv = sc.get(key)
                if isinstance(cv, dict) and cv.get("baseScore") is not None:
                    try:
                        s_val = float(cv["baseScore"])
                    except (ValueError, TypeError):
                        continue
                    if best_score is None or s_val > best_score:
                        best_score = s_val
                        best_vector = cv.get("vectorString")
                        best_sev = (cv.get("baseSeverity") or _severity_from_cvss(s_val)).upper()

    # Fallback severity from BSI aggregate_severity
    if best_sev == "UNKNOWN":
        agg = (meta.get("aggregate_severity") or {}).get("text", "").lower()
        for de_key, en_val in BSI_SEVERITY_MAP.items():
            if de_key in agg:
                best_sev = en_val
                break

    cves = _dedup_list(cves)
    primary_id = cves[0] if cves else (wid_id or "UNKNOWN")

    refs = [
        r.get("url") for r in (meta.get("references") or [])
        if isinstance(r, dict) and r.get("url")
    ]
    adv_url = (
        f"https://wid.cert-bund.de/portal/wid/securityadvisory?name={wid_id}"
        if wid_id else _BSI_KURZINFO_URL
    )

    date_pub = tracking.get("initial_release_date")
    date_upd = tracking.get("current_release_date") or date_pub

    return Advisory(
        cve_id=primary_id,
        source="BSI-Kurzinfo",
        severity=best_sev,
        description=description,
        published=date_pub,
        last_updated=date_upd,
        url=adv_url,
        cvss_score=best_score,
        cvss_vector=best_vector,
        cwes=_dedup_list(cwes),
        affected=_extract_csaf_products(doc.get("product_tree") or {}),
        references=_dedup_list(refs)[:5],
        related_cves=cves[1:] if len(cves) > 1 else [],
    )


def _fetch_bsi_csaf_raw(rel_path: str) -> Optional[dict]:
    try:
        doc = http_get_json(f"{_BSI_CSAF_BASE}/{rel_path.lstrip('/')}", retries=1, timeout=15)
        if isinstance(doc, dict):
            return doc
    except RuntimeError:
        pass
    return None


def _fetch_bsi_csaf_doc(rel_path: str) -> Optional[Advisory]:
    doc = _fetch_bsi_csaf_raw(rel_path)
    if doc is not None:
        return _parse_bsi_csaf(doc)
    return None


def _fetch_bsi_rss_fallback(cutoff: datetime, limit: int, cache_dir: Optional[Path] = None) -> list:
    """Fallback: parse BSI WID Kurzinformationen RSS XML feed."""
    advisories: list[Advisory] = []
    try:
        xml_text = _http_get_text(_BSI_RSS_URL, retries=2, timeout=20)
        root = ET.fromstring(xml_text)
    except Exception:
        return advisories

    raw_items: list[dict] = []
    for item in root.findall(".//item"):
        if len(raw_items) >= limit:
            break
        pub_raw = (item.findtext("pubDate") or "").strip()
        if pub_raw:
            try:
                pub_dt = parsedate_to_datetime(pub_raw)
                if pub_dt.tzinfo is None:
                    pub_dt = pub_dt.replace(tzinfo=timezone.utc)
                if pub_dt < cutoff:
                    continue
            except Exception:
                pass
        raw_items.append({
            "guid": (item.findtext("guid") or "").strip(),
            "title": (item.findtext("title") or "").strip(),
            "description": (item.findtext("description") or "").strip(),
            "link": (item.findtext("link") or _BSI_KURZINFO_URL).strip(),
            "pubDate": pub_raw,
        })

    new_items = _diff_and_update_source(
        cache_dir,
        "bsi_rss",
        raw_items,
        items_getter=lambda d: d if isinstance(d, list) else [],
        item_key_fn=lambda it: it.get("guid") or it.get("link") or it.get("title"),
    )

    for item in new_items:
        title = html.unescape(item.get("title") or "")
        desc  = html.unescape(item.get("description") or "")
        link  = item.get("link") or _BSI_KURZINFO_URL
        pub_raw = item.get("pubDate") or ""

        pub_iso = None
        if pub_raw:
            try:
                pub_dt = parsedate_to_datetime(pub_raw)
                if pub_dt.tzinfo is None:
                    pub_dt = pub_dt.replace(tzinfo=timezone.utc)
                pub_iso = pub_dt.astimezone(timezone.utc).isoformat()
            except Exception:
                pass

        # Extract severity tag from title e.g. "[hoch]", "[kritisch]"
        severity = "UNKNOWN"
        title_lower = title.lower()
        for de_key, en_val in BSI_SEVERITY_MAP.items():
            if f"[{de_key}]" in title_lower:
                severity = en_val
                break

        cves = _dedup_list([
            c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,}", f"{title} {desc}", re.IGNORECASE)
        ])
        wid_match = re.search(r"WID-SEC-[\w-]+", f"{link} {title}")
        primary_id = cves[0] if cves else (wid_match.group(0) if wid_match else "BSI-KURZINFO")

        advisories.append(Advisory(
            cve_id=primary_id,
            source="BSI-Kurzinfo",
            severity=severity,
            description=f"{title} — {desc}" if desc and desc != title else title,
            published=pub_iso,
            last_updated=pub_iso,
            url=link,
            related_cves=cves[1:] if len(cves) > 1 else [],
        ))

    return advisories


def fetch_bsi(hours: int, limit: int = 50, cache_dir: Optional[Path] = None) -> list:
    """
    Fetch recent BSI CERT-Bund WID Kurzinformationen
    (https://wid.cert-bund.de/portal/wid/kurzinformationen).

    Uses the official CSAF 2.0 change feed (`changes.csv`) for full CVSS vectors,
    CWEs, CVE mappings, and affected products, falling back to the WID RSS feed
    if needed.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    recent_paths: list[str] = []

    try:
        csv_text = _http_get_text(f"{_BSI_CSAF_BASE}/changes.csv", retries=2, timeout=20)
        reader = csv.reader(io.StringIO(csv_text))
        for row in reader:
            if len(row) < 2:
                continue
            rel_path, ts_str = row[0].strip(), row[1].strip()
            if not rel_path.endswith(".json"):
                continue
            ts_dt = _parse_iso_dt(ts_str)
            if not ts_dt:
                continue
            if ts_dt < cutoff:
                break
            recent_paths.append(rel_path)
            if len(recent_paths) >= limit:
                break
    except RuntimeError:
        recent_paths = []

    raw_docs: list[dict] = []
    if recent_paths:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(_fetch_bsi_csaf_raw, p) for p in recent_paths]
            for fut in as_completed(futures):
                try:
                    doc = fut.result()
                    if doc:
                        raw_docs.append(doc)
                except Exception:
                    continue

    advisories: list[Advisory] = []
    if raw_docs:
        new_docs = _diff_and_update_source(
            cache_dir,
            "bsi",
            raw_docs,
            items_getter=lambda d: d if isinstance(d, list) else [],
            item_key_fn=lambda doc: ((doc.get("document") or {}).get("tracking") or {}).get("id"),
        )
        for doc in new_docs:
            adv = _parse_bsi_csaf(doc)
            if adv:
                advisories.append(adv)
    else:
        advisories = _fetch_bsi_rss_fallback(cutoff, limit, cache_dir=cache_dir)

    return advisories


# --------------------------------------------------------------------------- #
# Source 5: ENISA EUVD (European Vulnerability Database)
# --------------------------------------------------------------------------- #

def _parse_euvd_item(item: dict, is_exploited: bool = False) -> Advisory:
    euvd_id = item.get("id") or item.get("euvd_id") or "UNKNOWN"

    # Extract CVE ID from aliases (string or list)
    aliases_raw = item.get("aliases") or ""
    if isinstance(aliases_raw, list):
        aliases_text = " ".join(str(x) for x in aliases_raw)
    else:
        aliases_text = str(aliases_raw)
    cve_matches = _dedup_list([
        c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,}", aliases_text, re.IGNORECASE)
    ])
    primary_id = cve_matches[0] if cve_matches else euvd_id

    score = item.get("baseScore")
    try:
        score = float(score) if score is not None else None
    except (ValueError, TypeError):
        score = None

    vector = item.get("baseScoreVector")
    severity = _severity_from_cvss(score)
    if is_exploited and severity in ("UNKNOWN", "LOW", "MEDIUM"):
        severity = "HIGH"

    # References may be newline-separated string or list
    refs_raw = item.get("references") or []
    if isinstance(refs_raw, str):
        refs = [r.strip() for r in refs_raw.splitlines() if r.strip().startswith("http")]
    elif isinstance(refs_raw, list):
        refs = [str(r).strip() for r in refs_raw if str(r).strip().startswith("http")]
    else:
        refs = []

    # Affected products / vendors
    products: list[AffectedProduct] = []
    by_key: dict[tuple[str, str], AffectedProduct] = {}
    vendors_list = item.get("enisaIdVendor") or []
    vendor_name = ""
    if isinstance(vendors_list, list) and vendors_list:
        first_v = vendors_list[0]
        if isinstance(first_v, dict):
            vendor_name = ((first_v.get("vendor") or {}).get("name", "") or first_v.get("name", "")).strip()
        elif isinstance(first_v, str):
            vendor_name = first_v.strip()
    if vendor_name.lower() in ("n/a", "unknown", "unspecified"):
        vendor_name = ""

    for prod in item.get("enisaIdProduct") or []:
        if isinstance(prod, dict):
            pname = ((prod.get("product") or {}).get("name", "") or prod.get("name", "")).strip()
            pver  = (prod.get("product_version") or "").strip()
            if not pname or pname.lower() in ("n/a", "unknown", "unspecified"):
                continue
            ver_clean = pver if pver and pver.lower() not in ("n/a", "unspecified") else ""
            key = (vendor_name.lower(), pname.lower())
            if key in by_key:
                if ver_clean and ver_clean not in by_key[key].versions:
                    by_key[key].versions.append(ver_clean)
            else:
                prod_obj = AffectedProduct(
                    name=pname,
                    vendor=vendor_name,
                    versions=[ver_clean] if ver_clean else [],
                )
                by_key[key] = prod_obj
                products.append(prod_obj)
        elif isinstance(prod, str):
            pname = prod.strip()
            if pname and pname.lower() not in ("n/a", "unknown", "unspecified"):
                key = (vendor_name.lower(), pname.lower())
                if key not in by_key:
                    prod_obj = AffectedProduct(name=pname, vendor=vendor_name)
                    by_key[key] = prod_obj
                    products.append(prod_obj)

    date_pub = item.get("datePublished") or item.get("published")
    date_upd = item.get("dateUpdated") or item.get("updated") or date_pub
    # ENISA EUVD API returns EPSS on a 0..100 percentage scale (e.g. 0.99 = 0.99% = 0.0099)
    epss_val = item.get("epss")
    try:
        if epss_val is not None:
            epss_pct = float(epss_val)
            epss_score = round(max(0.0, min(epss_pct / 100.0, 1.0)), 4)
        else:
            epss_score = None
    except (ValueError, TypeError):
        epss_score = None

    return Advisory(
        cve_id=primary_id,
        source="EUVD",
        severity=severity,
        description=html.unescape(item.get("description") or item.get("summary") or ""),
        published=date_pub,
        last_updated=date_upd,
        url=f"https://euvd.enisa.europa.eu/vulnerability/{euvd_id}",
        cvss_score=score,
        cvss_vector=vector,
        epss_score=epss_score,
        euvd_exploited=is_exploited,
        affected=products,
        references=_dedup_list(refs)[:5],
        related_cves=cve_matches[1:],
    )


def fetch_euvd(hours: int = 24, cache_dir: Optional[Path] = None) -> list:
    """
    Fetch latest and actively exploited vulnerabilities from ENISA EUVD.
    Note: EUVD's quick endpoints return the most recent / exploited entries.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    advisories: list[Advisory] = []
    seen_ids: set[str] = set()

    def _euvd_items(payload: object) -> list:
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            return payload.get("items", []) or []
        return []

    def _rebuild_euvd(remote: object, items: list) -> object:
        if isinstance(remote, dict):
            base = dict(remote)
            base["items"] = items
            return base
        return items

    endpoints = [
        ("https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities", True, "euvd_exploited"),
        ("https://euvdservices.enisa.europa.eu/api/lastvulnerabilities", False, "euvd_last"),
    ]
    for url, is_exploited, cache_name in endpoints:
        try:
            data = http_get_json(url, retries=2, timeout=20)
        except RuntimeError:
            continue
        items = _diff_and_update_source(
            cache_dir,
            cache_name,
            data,
            items_getter=_euvd_items,
            item_key_fn=lambda it: it.get("id") or it.get("euvd_id"),
            rebuild_payload_fn=_rebuild_euvd,
        )
        for item in items:
            if not isinstance(item, dict):
                continue
            adv = _parse_euvd_item(item, is_exploited=is_exploited)
            # Keep exploited entries within window (or always if no parseable date)
            upd_dt = _parse_iso_dt(adv.last_updated)
            if not is_exploited and upd_dt and upd_dt < cutoff:
                continue
            if adv.cve_id in seen_ids:
                continue
            seen_ids.add(adv.cve_id)
            advisories.append(adv)

    return advisories


# --------------------------------------------------------------------------- #
# Source 6: CIRCL Vulnerability-Lookup
# --------------------------------------------------------------------------- #

def _extract_cve5_record(rec: dict, source_label: str = "CIRCL") -> Optional[Advisory]:
    """Parse a CVE JSON 5.0 record (used by CIRCL Vulnerability-Lookup & CVE.org)."""
    meta = rec.get("cveMetadata") or {}
    cve_id = meta.get("cveId") or rec.get("id")
    if not cve_id:
        return None

    containers = rec.get("containers") or {}
    cna = containers.get("cna") or {}
    adps = containers.get("adp") or []

    # Description
    desc = ""
    for d in cna.get("descriptions") or []:
        if isinstance(d, dict) and d.get("lang", "").startswith("en"):
            desc = html.unescape(d.get("value", ""))
            break
    if not desc and cna.get("descriptions"):
        first = cna["descriptions"][0]
        if isinstance(first, dict):
            desc = html.unescape(first.get("value", ""))

    # Metrics (CVSS + SSVC across CNA & ADP; prefer CVSS 4.0 -> 3.1 -> 3.0 -> 2.0)
    score, vector, severity = None, None, "UNKNOWN"
    best_cvss_rank = -1
    ssvc_exp, ssvc_auto, ssvc_impact = None, None, None
    cvss_key_ranks = {"cvssV4_0": 4, "cvssV3_1": 3, "cvssV3_0": 2, "cvssV2_0": 1}

    all_metrics = list(cna.get("metrics") or [])
    for adp in adps:
        if isinstance(adp, dict):
            all_metrics.extend(adp.get("metrics") or [])

    for m in all_metrics:
        if not isinstance(m, dict):
            continue
        for k, rank in cvss_key_ranks.items():
            if k in m and isinstance(m[k], dict) and rank > best_cvss_rank:
                raw_score = m[k].get("baseScore")
                try:
                    parsed_score = float(raw_score) if raw_score is not None else None
                except (ValueError, TypeError):
                    parsed_score = None
                if parsed_score is not None:
                    best_cvss_rank = rank
                    score = parsed_score
                    vector = m[k].get("vectorString")
                    severity = (m[k].get("baseSeverity") or _severity_from_cvss(score)).upper()
        other = m.get("other")
        if isinstance(other, dict) and str(other.get("type", "")).lower() == "ssvc":
            opts = (other.get("content") or {}).get("options") or []
            for opt in opts:
                if not isinstance(opt, dict):
                    continue
                if "Exploitation" in opt:
                    ssvc_exp = str(opt["Exploitation"]).lower()
                if "Automatable" in opt:
                    ssvc_auto = str(opt["Automatable"]).lower()
                if "Technical Impact" in opt:
                    ssvc_impact = str(opt["Technical Impact"]).lower()

    # CWEs across CNA & ADP (e.g. CISA Vulnrichment ADP)
    cwes = []
    all_problem_types = list(cna.get("problemTypes") or [])
    for adp in adps:
        if isinstance(adp, dict):
            all_problem_types.extend(adp.get("problemTypes") or [])
    for pt in all_problem_types:
        if not isinstance(pt, dict):
            continue
        for d in pt.get("descriptions") or []:
            if not isinstance(d, dict):
                continue
            cwe_id = d.get("cweId")
            if isinstance(cwe_id, str) and cwe_id.startswith("CWE-"):
                cwes.append(cwe_id)

    # Affected products (check CNA first, then ADP containers; fall back to packageName)
    products: list[AffectedProduct] = []
    by_key: dict[tuple[str, str], AffectedProduct] = {}
    aff_sources = list(cna.get("affected") or [])
    if not aff_sources:
        for adp in adps:
            if isinstance(adp, dict):
                aff_sources.extend(adp.get("affected") or [])

    for aff in aff_sources:
        if not isinstance(aff, dict):
            continue
        vendor = html.unescape((aff.get("vendor") or "").strip())
        prod = html.unescape((aff.get("product") or "").strip())
        if not prod or prod.lower() == "n/a":
            prod = html.unescape((aff.get("packageName") or "").strip())
        if not prod or prod.lower() == "n/a":
            continue
        if vendor.lower() == "n/a":
            vendor = ""
        default_status = aff.get("defaultStatus")
        vers = []
        for v in aff.get("versions") or []:
            if not isinstance(v, dict):
                continue
            status = v.get("status") or default_status
            if status != "affected":
                continue
            start_ver = str(v.get("version") or "").strip()
            has_start = start_ver and start_ver.lower() not in ("0", "*", "unspecified", "n/a")
            less_than = str(v.get("lessThan") or "").strip()
            less_eq = str(v.get("lessThanOrEqual") or "").strip()
            if less_than and less_than.lower() not in ("*", "unspecified", "n/a"):
                vers.append(f">= {start_ver}, < {less_than}" if has_start else f"< {less_than}")
            elif less_eq and less_eq.lower() not in ("*", "unspecified", "n/a"):
                vers.append(f">= {start_ver}, <= {less_eq}" if has_start else f"<= {less_eq}")
            elif has_start:
                vers.append(start_ver)
        key = (vendor.lower(), prod.lower())
        if key in by_key:
            existing = by_key[key]
            for ver in vers:
                if ver not in existing.versions and len(existing.versions) < 5:
                    existing.versions.append(ver)
        else:
            prod_obj = AffectedProduct(name=prod, vendor=vendor, versions=_dedup_list(vers)[:5])
            by_key[key] = prod_obj
            products.append(prod_obj)

    # References & exploit tags
    refs, exploit_refs = [], []
    all_refs = list(cna.get("references") or [])
    for adp in adps:
        if isinstance(adp, dict):
            all_refs.extend(adp.get("references") or [])
    for r in all_refs:
        if not isinstance(r, dict) or not r.get("url"):
            continue
        refs.append(r["url"])
        tags = [str(t).lower() for t in (r.get("tags") or [])]
        if any("exploit" in t or "poc" in t for t in tags):
            exploit_refs.append(r["url"])

    date_pub = meta.get("datePublished")
    date_upd = meta.get("dateUpdated") or date_pub

    return Advisory(
        cve_id=cve_id,
        source=source_label,
        severity=severity,
        description=desc,
        published=date_pub,
        last_updated=date_upd,
        url=f"https://vulnerability.circl.lu/vuln/{cve_id}",
        cvss_score=score,
        cvss_vector=vector,
        cwes=_dedup_list(cwes),
        ssvc_exploitation=ssvc_exp,
        ssvc_automatable=ssvc_auto,
        ssvc_technical_impact=ssvc_impact,
        exploit_refs=_dedup_list(exploit_refs)[:5],
        affected=products[:8],
        references=_dedup_list(refs)[:5],
    )


def fetch_circl(hours: int = 24, limit: int = 50, cache_dir: Optional[Path] = None) -> list:
    """Fetch recently updated vulnerabilities from CIRCL Vulnerability-Lookup."""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    data = None
    for url in (
        f"https://vulnerability.circl.lu/api/vulnerability/last?per_page={min(limit, 50)}",
        "https://cve.circl.lu/api/last",
    ):
        try:
            data = http_get_json(url, retries=2, timeout=25)
            if data:
                break
        except RuntimeError:
            continue

    if not data:
        return []

    def _circl_items(payload: object) -> list:
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            return payload.get("results") or payload.get("data") or []
        return []

    def _rebuild_circl(remote: object, items: list) -> object:
        if isinstance(remote, dict):
            base = dict(remote)
            if "results" in base or "data" not in base:
                base["results"] = items
            else:
                base["data"] = items
            return base
        return items

    records = _diff_and_update_source(
        cache_dir,
        "circl",
        data,
        items_getter=_circl_items,
        item_key_fn=lambda r: (r.get("cveMetadata") or {}).get("cveId") or r.get("id"),
        rebuild_payload_fn=_rebuild_circl,
    )
    advisories: list[Advisory] = []

    for rec in records:
        if len(advisories) >= limit or not isinstance(rec, dict):
            continue
        if "cveMetadata" in rec or "containers" in rec:
            adv = _extract_cve5_record(rec, source_label="CIRCL")
        else:
            # Legacy cve-search JSON shape
            cve_id = rec.get("id")
            if not cve_id:
                continue
            score = rec.get("cvss")
            try:
                score = float(score) if score is not None else None
            except (ValueError, TypeError):
                score = None
            cwe = rec.get("cwe")
            adv = Advisory(
                cve_id=cve_id,
                source="CIRCL",
                severity=_severity_from_cvss(score),
                description=rec.get("summary", ""),
                published=rec.get("Published"),
                last_updated=rec.get("Modified") or rec.get("Published"),
                url=f"https://vulnerability.circl.lu/vuln/{cve_id}",
                cvss_score=score,
                cvss_vector=rec.get("cvss-vector"),
                cwes=[cwe] if isinstance(cwe, str) and cwe.startswith("CWE-") else [],
                references=_dedup_list(rec.get("references") or [])[:5],
            )
        if not adv:
            continue
        upd_dt = _parse_iso_dt(adv.last_updated)
        if upd_dt and upd_dt < cutoff:
            continue
        advisories.append(adv)

    return advisories


# --------------------------------------------------------------------------- #
# Deduplication / Multi-Source Merging
# --------------------------------------------------------------------------- #

_SSVC_EXP_ORDER = {"active": 3, "poc": 2, "none": 1}
_SSVC_AUTO_ORDER = {"yes": 2, "no": 1}
_SSVC_IMPACT_ORDER = {"total": 2, "partial": 1}


def _pick_stronger(current: Optional[str], candidate: Optional[str], order: dict) -> Optional[str]:
    if not candidate:
        return current
    if not current:
        return candidate
    if order.get(candidate.lower(), 0) > order.get(current.lower(), 0):
        return candidate
    return current


def merge_advisories(advisories: list) -> list:
    """
    Merge advisories sharing the same advisory/CVE ID across multiple sources,
    preserving the richest metadata and unioning affected products & links.
    """
    merged: dict[str, Advisory] = {}
    passthrough: list[Advisory] = []

    for adv in advisories:
        if not adv.cve_id or adv.cve_id in ("UNKNOWN", "BSI-KURZINFO"):
            passthrough.append(adv)
            continue

        if adv.cve_id not in merged:
            merged[adv.cve_id] = adv
            continue

        base = merged[adv.cve_id]
        base.sources = _dedup_list(base.sources + adv.sources)
        base.source = ", ".join(base.sources)

        if SEVERITY_ORDER.get(adv.severity, 0) > SEVERITY_ORDER.get(base.severity, 0):
            base.severity = adv.severity
        if len(adv.description) > len(base.description):
            base.description = adv.description
        if adv.cvss_score is not None and (base.cvss_score is None or adv.cvss_score > base.cvss_score):
            base.cvss_score = adv.cvss_score
            if adv.cvss_vector:
                base.cvss_vector = adv.cvss_vector
        elif adv.cvss_vector and not base.cvss_vector:
            base.cvss_vector = adv.cvss_vector
        if adv.published and not base.published:
            base.published = adv.published
        if adv.url and (not base.url or base.url == _KEV_CATALOG_URL) and adv.url != _KEV_CATALOG_URL:
            base.url = adv.url

        # Keep the newest last_updated timestamp
        base_dt = _parse_iso_dt(base.last_updated)
        adv_dt  = _parse_iso_dt(adv.last_updated)
        if adv_dt and (not base_dt or adv_dt > base_dt):
            base.last_updated = adv.last_updated

        if adv.epss_score is not None and (base.epss_score is None or adv.epss_score > base.epss_score):
            base.epss_score = adv.epss_score
            if adv.epss_percentile is not None:
                base.epss_percentile = adv.epss_percentile
        elif adv.epss_percentile is not None and base.epss_percentile is None:
            base.epss_percentile = adv.epss_percentile

        base.in_kev = base.in_kev or adv.in_kev
        if adv.ransomware_use == "Known" or (adv.ransomware_use and not base.ransomware_use):
            base.ransomware_use = adv.ransomware_use
        if adv.kev_due_date and not base.kev_due_date:
            base.kev_due_date = adv.kev_due_date
        base.euvd_exploited = base.euvd_exploited or adv.euvd_exploited

        base.ssvc_exploitation = _pick_stronger(base.ssvc_exploitation, adv.ssvc_exploitation, _SSVC_EXP_ORDER)
        base.ssvc_automatable = _pick_stronger(base.ssvc_automatable, adv.ssvc_automatable, _SSVC_AUTO_ORDER)
        base.ssvc_technical_impact = _pick_stronger(base.ssvc_technical_impact, adv.ssvc_technical_impact, _SSVC_IMPACT_ORDER)

        base.cwes         = _dedup_list(base.cwes + adv.cwes)
        base.poc_urls     = _dedup_list(base.poc_urls + adv.poc_urls)[:5]
        base.exploit_refs = _dedup_list(base.exploit_refs + adv.exploit_refs)[:5]
        base.references   = _dedup_list(base.references + adv.references)[:8]
        base.related_cves = _dedup_list(base.related_cves + adv.related_cves)

        existing_by_key = {(p.vendor.lower(), p.name.lower()): p for p in base.affected}
        for p in adv.affected:
            k = (p.vendor.lower(), p.name.lower())
            if k not in existing_by_key:
                base.affected.append(p)
                existing_by_key[k] = p
            elif p.versions:
                existing_by_key[k].versions = _dedup_list(existing_by_key[k].versions + p.versions)

    return list(merged.values()) + passthrough


# --------------------------------------------------------------------------- #
# Enrichments: EPSS, CISA KEV Cross-Check, CVE.org SSVC, PoC-in-GitHub
# --------------------------------------------------------------------------- #

def enrich_epss(advisories: list) -> None:
    """
    Fetch EPSS scores from FIRST.org for all CVE IDs in the advisory list.
    """
    cve_map: dict[str, list[Advisory]] = {}
    for a in advisories:
        for cve_id in [a.cve_id] + a.related_cves:
            if cve_id.startswith("CVE-"):
                cve_map.setdefault(cve_id, []).append(a)

    if not cve_map:
        return

    cve_ids = list(cve_map.keys())
    for i in range(0, len(cve_ids), 100):
        chunk = cve_ids[i : i + 100]
        url = f"https://api.first.org/data/v1/epss?cve={','.join(chunk)}&format=json"
        try:
            data = http_get_json(url)
        except RuntimeError:
            continue
        for entry in data.get("data", []):
            cve_id = entry.get("cve")
            try:
                score  = float(entry["epss"])
                pctile = float(entry["percentile"])
            except (KeyError, TypeError, ValueError):
                continue
            for adv in cve_map.get(cve_id, []):
                if (
                    adv.epss_score is None
                    or score > adv.epss_score
                    or (adv.epss_percentile is None and adv.cve_id == cve_id)
                ):
                    adv.epss_score      = round(score, 4)
                    adv.epss_percentile = round(pctile, 4)


def enrich_kev_crosscheck(advisories: list) -> int:
    """
    Cross-check ALL advisories against the full CISA KEV catalog so CVEs from
    NVD, GHSA, BSI, EUVD or CIRCL are flagged if actively exploited / ransomware.
    """
    try:
        data = _get_kev_catalog()
    except RuntimeError:
        return 0

    kev_by_cve = {
        v.get("cveID"): v
        for v in data.get("vulnerabilities", [])
        if v.get("cveID")
    }
    hits = 0
    for a in advisories:
        for cid in [a.cve_id] + a.related_cves:
            if cid in kev_by_cve:
                v = kev_by_cve[cid]
                if not a.in_kev:
                    hits += 1
                a.in_kev = True
                a.ransomware_use = v.get("knownRansomwareCampaignUse") or a.ransomware_use
                a.kev_due_date   = v.get("dueDate") or a.kev_due_date
                a.cwes = _dedup_list(
                    a.cwes + [c for c in v.get("cwes", []) if isinstance(c, str) and c.startswith("CWE-")]
                )
                if not a.affected and v.get("product"):
                    a.affected = [AffectedProduct(
                        name=v["product"],
                        vendor=v.get("vendorProject", ""),
                    )]
                break
    return hits


def _fetch_cve_org_and_poc(cve_id: str) -> tuple:
    """
    Worker for a single CVE ID:
      1. MITRE CVE Services API (cveawg.mitre.org) -> SSVC, CVSS vector, CWE, exploit refs
      2. nomi-sec/PoC-in-GitHub raw JSON -> public GitHub PoC repositories
    """
    cve5_adv = None
    poc_urls: list[str] = []

    try:
        rec = http_get_json(f"https://cveawg.mitre.org/api/cve/{cve_id}", retries=1, timeout=10)
        if isinstance(rec, dict):
            cve5_adv = _extract_cve5_record(rec, source_label="CVE.org")
    except RuntimeError:
        pass

    parts = cve_id.split("-")
    if len(parts) == 3 and parts[1].isdigit():
        year = parts[1]
        poc_url = f"https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve_id}.json"
        try:
            pocs = http_get_json(poc_url, retries=1, timeout=8)
            if isinstance(pocs, list):
                for p in pocs:
                    if isinstance(p, dict) and p.get("html_url"):
                        poc_urls.append(p["html_url"])
        except RuntimeError:
            pass

    return cve_id, cve5_adv, poc_urls


def enrich_deep_intel(advisories: list, max_cves: int = 200) -> tuple[int, int]:
    """
    Enrich advisories in parallel with CVE.org (CISA SSVC, CVSS vectors, CWEs,
    affected products, exploit tags) and PoC-in-GitHub repository links.
    Prioritises KEV/exploited entries and CVEs missing affected product data.
    Pass max_cves=0 to enrich all unique CVEs without a cap.
    """
    candidates = [a for a in advisories if a.cve_id.startswith("CVE-")]
    candidates.sort(
        key=lambda a: (
            1 if (a.in_kev or a.euvd_exploited) else 0,
            1 if not a.affected else 0,
            SEVERITY_ORDER.get(a.severity, 0),
            a.epss_score or 0.0,
            a.cvss_score or 0.0,
        ),
        reverse=True,
    )

    cve_map: dict[str, list[Advisory]] = {}
    for a in candidates:
        if max_cves > 0 and len(cve_map) >= max_cves and a.cve_id not in cve_map:
            continue
        cve_map.setdefault(a.cve_id, []).append(a)

    if not cve_map:
        return 0, 0

    ssvc_hits = 0
    poc_hits = 0

    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = [pool.submit(_fetch_cve_org_and_poc, cid) for cid in cve_map]
        for fut in as_completed(futures):
            try:
                cid, cve5_adv, poc_urls = fut.result()
            except Exception:
                continue

            for adv in cve_map.get(cid, []):
                if cve5_adv:
                    prev_exp = adv.ssvc_exploitation
                    adv.ssvc_exploitation = _pick_stronger(
                        adv.ssvc_exploitation, cve5_adv.ssvc_exploitation, _SSVC_EXP_ORDER
                    )
                    if adv.ssvc_exploitation and adv.ssvc_exploitation != prev_exp:
                        ssvc_hits += 1
                    adv.ssvc_automatable = _pick_stronger(
                        adv.ssvc_automatable, cve5_adv.ssvc_automatable, _SSVC_AUTO_ORDER
                    )
                    adv.ssvc_technical_impact = _pick_stronger(
                        adv.ssvc_technical_impact, cve5_adv.ssvc_technical_impact, _SSVC_IMPACT_ORDER
                    )
                    if cve5_adv.cvss_vector and not adv.cvss_vector:
                        adv.cvss_vector = cve5_adv.cvss_vector
                    if cve5_adv.cvss_score is not None and adv.cvss_score is None:
                        adv.cvss_score = cve5_adv.cvss_score
                        if adv.severity == "UNKNOWN":
                            adv.severity = _severity_from_cvss(adv.cvss_score)
                    if cve5_adv.cwes:
                        adv.cwes = _dedup_list(adv.cwes + cve5_adv.cwes)
                    if cve5_adv.exploit_refs:
                        adv.exploit_refs = _dedup_list(adv.exploit_refs + cve5_adv.exploit_refs)[:5]
                    if cve5_adv.published and not adv.published:
                        adv.published = cve5_adv.published
                    if not adv.affected and cve5_adv.affected:
                        adv.affected = cve5_adv.affected
                    elif adv.affected and cve5_adv.affected:
                        cve5_by_key = {(p.vendor.lower(), p.name.lower()): p for p in cve5_adv.affected}
                        for p in adv.affected:
                            if not p.versions:
                                match_p = cve5_by_key.get((p.vendor.lower(), p.name.lower()))
                                if match_p and match_p.versions:
                                    p.versions = list(match_p.versions)

                if poc_urls:
                    adv.poc_urls = _dedup_list(adv.poc_urls + poc_urls)[:5]
                    poc_hits += 1

    return ssvc_hits, poc_hits


# --------------------------------------------------------------------------- #
# 4-Dimension Risk Assessment Engine
# (Exploitation, Reachability, Criticality, Business Process)
# --------------------------------------------------------------------------- #

def _parse_cvss_vector(vector: Optional[str]) -> dict:
    """Parse a CVSS v2 / v3.x / v4.0 vector string into metric key-value pairs."""
    if not vector:
        return {}
    metrics = {}
    for token in vector.strip("() ").split("/"):
        if ":" in token:
            k, v = token.split(":", 1)
            if k != "CVSS":
                metrics[k.upper()] = v.upper()
    return metrics


def _rate_exploitation(a: Advisory) -> tuple[str, str]:
    """Rate exploitation indicators (KEV, Ransomware, EUVD, SSVC, PoCs, EPSS)."""
    signals = []
    score = 0

    if a.in_kev:
        kev_note = "Listed in CISA KEV (confirmed active exploitation)"
        if a.ransomware_use == "Known":
            kev_note += ", known ransomware campaign use"
        signals.append(kev_note)
        score = max(score, 4)

    if a.euvd_exploited:
        signals.append("ENISA EUVD: actively exploited")
        score = max(score, 4)

    if a.ssvc_exploitation:
        exp = a.ssvc_exploitation.lower()
        if exp == "active":
            signals.append("CISA SSVC Exploitation: active")
            score = max(score, 4)
        elif exp == "poc":
            signals.append("CISA SSVC Exploitation: PoC available")
            score = max(score, 3)
        elif exp == "none":
            signals.append("CISA SSVC Exploitation: none")
            score = max(score, 1)

    if a.poc_urls:
        signals.append(f"{len(a.poc_urls)} public GitHub PoC(s) found")
        score = max(score, 3)

    if a.exploit_refs:
        signals.append(f"{len(a.exploit_refs)} exploit-tagged reference(s) (NVD/CVE.org)")
        score = max(score, 3)

    if a.epss_score is not None:
        pct = f" ({a.epss_percentile * 100:.1f}th percentile)" if a.epss_percentile is not None else ""
        signals.append(f"EPSS {a.epss_score * 100:.2f}%{pct}")
        if a.epss_score >= 0.50:
            score = max(score, 4)
        elif a.epss_score >= 0.10:
            score = max(score, 3)
        elif a.epss_score >= 0.01 or (a.epss_percentile is not None and a.epss_percentile >= 0.70):
            score = max(score, 2)
        else:
            score = max(score, 1)

    if not signals:
        return "UNKNOWN", "No exploitation indicators or EPSS data available."
    return SCORE_TO_RATING[score], "; ".join(signals)


def _rate_reachability(a: Advisory, vec: dict) -> tuple[str, str]:
    """Rate reachability / attack surface."""
    av = vec.get("AV")
    ac = vec.get("AC")
    pr = vec.get("PR")
    ui = vec.get("UI")
    # AU is Authentication ONLY in CVSS v2 (where PR is absent); in CVSS v4.0 AU is Automatable.
    au = vec.get("AU") if pr is None else None

    details = []
    score = 0

    if av:
        av_map = {
            "N": "Network/Remote (AV:N)",
            "A": "Adjacent Network (AV:A)",
            "L": "Local (AV:L)",
            "P": "Physical (AV:P)",
        }
        details.append(av_map.get(av, f"AV:{av}"))

        if pr:
            pr_map = {"N": "no auth (PR:N)", "L": "low privileges (PR:L)", "H": "high privileges (PR:H)"}
            details.append(pr_map.get(pr, f"PR:{pr}"))
        elif au:
            au_map = {"N": "no auth (Au:N)", "S": "single auth (Au:S)", "M": "multiple auth (Au:M)"}
            details.append(au_map.get(au, f"Au:{au}"))

        if ui:
            ui_map = {"N": "no user interaction (UI:N)", "R": "user interaction required (UI:R)",
                      "P": "passive interaction (UI:P)", "A": "active interaction (UI:A)"}
            details.append(ui_map.get(ui, f"UI:{ui}"))

        if ac:
            ac_map = {"L": "low complexity (AC:L)", "H": "high complexity (AC:H)", "M": "medium complexity (AC:M)"}
            details.append(ac_map.get(ac, f"AC:{ac}"))

        no_auth = (pr == "N") if pr is not None else (au == "N")
        no_ui   = (ui in (None, "N"))
        low_ac  = (ac in (None, "L"))

        if av == "N":
            if no_auth and no_ui and low_ac:
                score = 4
            elif pr == "H" or (pr is None and au == "M"):
                score = 2
            else:
                score = 3
        elif av == "A":
            score = 2
        else:
            score = 1
    else:
        # Fallback heuristic from description text when no CVSS vector is present
        text = a.description.lower()
        if any(k in text for k in ("unauthenticated", "pre-auth", "without authentication", "remote code execution", "remotely")):
            score = 4 if any(k in text for k in ("unauthenticated", "pre-auth", "without authentication")) else 3
            details.append("Inferred from description: remote/network attack likely")
        elif any(k in text for k in ("local attacker", "local user", "local privilege")):
            score = 1
            details.append("Inferred from description: local access required")

    if a.ssvc_automatable:
        details.append(f"SSVC Automatable: {a.ssvc_automatable}")
        if a.ssvc_automatable.lower() == "yes" and av == "N":
            score = max(score, 4)

    if not details:
        return "UNKNOWN", "No CVSS vector or reachability clues available."
    return SCORE_TO_RATING[score], ", ".join(details)


def _rate_criticality(a: Advisory, vec: dict) -> tuple[str, str]:
    """Rate technical criticality & impact."""
    details = []
    score = 0

    if a.cvss_score is not None:
        details.append(f"CVSS {a.cvss_score:.1f} ({a.severity})")
        if a.cvss_score >= 9.0:
            score = 4
        elif a.cvss_score >= 7.0:
            score = 3
        elif a.cvss_score >= 4.0:
            score = 2
        elif a.cvss_score > 0:
            score = 1
    elif a.severity != "UNKNOWN":
        details.append(f"Severity: {a.severity}")
        score = SEVERITY_ORDER.get(a.severity, 0)

    # CIA Impact & Scope from CVSS vector (v3 / v4)
    c_imp = vec.get("C") or vec.get("VC")
    i_imp = vec.get("I") or vec.get("VI")
    a_imp = vec.get("A") or vec.get("VA")
    # S is Scope in CVSS v3.x (when C/I/A exist); in CVSS v4.0 S is Safety.
    scope = vec.get("S") if "VC" not in vec else None
    cia_parts = []
    if c_imp:
        cia_parts.append(f"C:{c_imp}")
    if i_imp:
        cia_parts.append(f"I:{i_imp}")
    if a_imp:
        cia_parts.append(f"A:{a_imp}")
    if cia_parts:
        cia_str = "CIA(" + "/".join(cia_parts) + ")"
        if scope == "C":
            cia_str += ", Scope Changed (S:C)"
        details.append(cia_str)

    if a.ssvc_technical_impact:
        details.append(f"SSVC Technical Impact: {a.ssvc_technical_impact}")
        if a.ssvc_technical_impact.lower() == "total" and a.cvss_score is not None and a.cvss_score >= 8.0 and scope == "C":
            score = max(score, 4)

    cwe_labels = [f"{c} ({HIGH_IMPACT_CWES[c]})" for c in a.cwes if c in HIGH_IMPACT_CWES]
    if cwe_labels:
        details.append("Weakness: " + ", ".join(cwe_labels[:2]))
    elif a.cwes:
        details.append("CWE: " + ", ".join(a.cwes[:2]))

    if not details:
        return "UNKNOWN", "No CVSS or severity data available."
    return SCORE_TO_RATING[score], " | ".join(details)


def _rate_business_process(a: Advisory, vec: dict) -> tuple[str, str, str]:
    """
    Rate business process & CIA relevance based on affected vendors/products,
    description context, and CIA impact.
    """
    haystack_parts = [a.description]
    for p in a.affected:
        haystack_parts.append(p.vendor)
        haystack_parts.append(p.name)
    haystack = " ".join(haystack_parts).lower()

    matched_rating = "UNKNOWN"
    matched_cat = "Manual classification required"
    matched_kw = None

    for rating, category, patterns in _BUSINESS_PROCESS_PATTERNS:
        for kw_label, pattern in patterns:
            if pattern.search(haystack):
                matched_rating = rating
                matched_cat = category
                matched_kw = kw_label
                break
        if matched_kw:
            break

    # Build CIA business impact explanation
    c_imp = vec.get("C") or vec.get("VC")
    i_imp = vec.get("I") or vec.get("VI")
    a_imp = vec.get("A") or vec.get("VA")
    cia_impacts = []
    if c_imp in ("H", "C"):
        cia_impacts.append("Confidentiality (data exposure)")
    if i_imp in ("H", "C"):
        cia_impacts.append("Integrity (tampering)")
    if a_imp in ("H", "C"):
        cia_impacts.append("Availability (service disruption)")

    details = []
    if matched_kw:
        details.append(f"Matched via '{matched_kw}'")
    else:
        details.append("No standard business process matched automatically (asset mapping recommended)")

    if cia_impacts:
        details.append("CIA impact: " + ", ".join(cia_impacts))

    if a.ransomware_use == "Known":
        details.append("Ransomware risk (operational disruption)")
        if RATING_ORDER.get(matched_rating, 0) < 4:
            matched_rating = "CRITICAL"

    return matched_rating, matched_cat, "; ".join(details)


def assess_risk(advisories: list) -> None:
    """Compute the 4-dimension RiskAssessment for every advisory in-place."""
    for a in advisories:
        vec = _parse_cvss_vector(a.cvss_vector)

        exp_r, exp_d = _rate_exploitation(a)
        rch_r, rch_d = _rate_reachability(a, vec)
        crt_r, crt_d = _rate_criticality(a, vec)
        bp_r, bp_cat, bp_d = _rate_business_process(a, vec)

        # Weighted composite score across available dimensions
        weights = [
            (RATING_ORDER[exp_r], 0.35),
            (RATING_ORDER[rch_r], 0.25),
            (RATING_ORDER[crt_r], 0.25),
            (RATING_ORDER[bp_r],  0.15),
        ]
        active = [(val, w) for val, w in weights if val > 0]
        if active:
            total_w = sum(w for _, w in active)
            composite = sum(val * w for val, w in active) / total_w
        else:
            composite = 0.0

        # Active exploitation + high/critical technical impact escalates overall score
        if (a.in_kev or a.euvd_exploited or a.ssvc_exploitation == "active") and RATING_ORDER[crt_r] >= 3:
            composite = max(composite, 3.6)

        if composite >= 3.4:
            overall = "CRITICAL"
        elif composite >= 2.5:
            overall = "HIGH"
        elif composite >= 1.5:
            overall = "MEDIUM"
        elif composite > 0:
            overall = "LOW"
        else:
            overall = "UNKNOWN"

        a.risk = RiskAssessment(
            exploitation_rating=exp_r,
            exploitation_details=exp_d,
            reachability_rating=rch_r,
            reachability_details=rch_d,
            criticality_rating=crt_r,
            criticality_details=crt_d,
            business_process_rating=bp_r,
            business_process_category=bp_cat,
            business_process_details=bp_d,
            overall_rating=overall,
            overall_score=round(composite, 2),
        )


def is_incomplete(a: Advisory) -> bool:
    """
    Return True if an advisory has almost no actionable information
    (e.g. UNKNOWN overall rating and missing description/CVSS/affected products).
    """
    has_desc = bool(a.description and a.description.strip())
    has_risk = a.risk.overall_rating != "UNKNOWN"
    has_tech = (a.cvss_score is not None) or (a.severity != "UNKNOWN") or bool(a.affected)
    has_exploit = (
        a.in_kev
        or a.euvd_exploited
        or bool(a.poc_urls)
        or bool(a.exploit_refs)
        or (a.ssvc_exploitation in ("active", "poc"))
    )
    if has_exploit:
        return False
    if not has_risk and not (has_desc and has_tech):
        return True
    if not has_desc and not has_tech:
        return True
    return False


# --------------------------------------------------------------------------- #
# Serialisation & Programmatic API
# --------------------------------------------------------------------------- #

def advisories_to_dicts(advisories: list) -> list[dict]:
    """Sort advisories by priority and serialise them to JSON-ready dicts."""
    def _serialise(a: Advisory) -> dict:
        d = asdict(a)
        d["affected_display"] = [str(AffectedProduct(**p)) for p in d["affected"]]
        return d

    ordered = sorted(advisories, key=lambda x: x.sort_key, reverse=True)
    return [_serialise(a) for a in ordered]


def save_json(advisories_or_dicts: list, path: str) -> None:
    """Write advisories (or already-serialised dicts) atomically to a JSON file."""
    if advisories_or_dicts and isinstance(advisories_or_dicts[0], Advisory):
        payload = advisories_to_dicts(advisories_or_dicts)
    else:
        payload = advisories_or_dicts
    target = Path(path)
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent, delete=False) as fh:
            temporary = Path(fh.name)
            json.dump(payload, fh, indent=2, ensure_ascii=False, allow_nan=False)
            fh.write("\n")
        temporary.replace(target)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def collect_cves(
    hours: int = 24,
    sources: Optional[list[str]] = None,
    ghsa_ecosystem: Optional[str] = None,
    limit: int = 50,
    nvd_key: Optional[str] = None,
    ghsa_token: Optional[str] = None,
    epss: bool = True,
    enrich: bool = True,
    enrich_limit: int = 200,
    merge: bool = True,
    skip_incomplete: bool = False,
    skip_low: bool = False,
    out_path: Optional[str] = None,
    cache_dir: Optional[Path] = DEFAULT_CACHE_DIR,
    use_cache: bool = True,
    reset_cache: bool = False,
) -> list[dict]:
    """
    Collect, enrich, rate, and filter CVEs silently and return the result
    as a JSON-serialisable list of dicts.

    By default, maintains the original raw JSON from each online source in
    `cache_dir`, diffs each run's downloaded JSON against the local copy, and
    only processes new or changed entries.

    Args:
        hours: Look-back window in hours (default: 24).
        sources: Optional subset of ["nvd", "kev", "ghsa", "bsi", "euvd", "circl"].
                 Defaults to all sources when None.
        ghsa_ecosystem: Optional GHSA ecosystem filter (e.g. "pip", "npm", "go").
        limit: Max records per source (default: 50).
        nvd_key: Optional NVD API key (falls back to NVD_API_KEY env var).
        ghsa_token: Optional GitHub token (falls back to GITHUB_TOKEN env var).
        epss: Whether to enrich with FIRST.org EPSS scores (default: True).
        enrich: Whether to enrich with CVE.org SSVC & PoC-in-GitHub (default: True).
        enrich_limit: Max unique CVEs for deep enrichment (default: 200).
        merge: Deduplicate/merge identical CVE IDs across sources (default: True).
        skip_incomplete: Drop entries with almost no actionable info (default: False).
        skip_low: Drop advisories with LOW overall risk rating (default: False).
        out_path: Optional file path to also write the JSON output.
        cache_dir: Directory for local raw source JSON snapshots (default: .cve_cache).
        use_cache: Diff against local raw source JSON and only handle new/changed items (default: True).
        reset_cache: Clear existing local raw source JSON snapshots before fetching (default: False).

    Returns:
        Sorted list of advisory dicts ready for JSON use.
    """
    api_key    = nvd_key    or os.environ.get("NVD_API_KEY")
    gh_token   = ghsa_token or os.environ.get("GITHUB_TOKEN")
    selected   = {s.lower() for s in sources} if sources else {"nvd", "kev", "ghsa", "bsi", "euvd", "circl"}
    resolved_cache: Optional[Path] = (
        (Path(cache_dir) if cache_dir is not None else DEFAULT_CACHE_DIR) if use_cache else None
    )
    if reset_cache and resolved_cache is not None:
        clear_source_cache(resolved_cache)

    advisories: list[Advisory] = []

    def _run(fn, *fn_args):
        nonlocal advisories
        try:
            advisories += fn(*fn_args)
        except Exception:
            pass

    if "nvd" in selected:
        _run(fetch_nvd, hours, limit, api_key, resolved_cache)
    if "kev" in selected or "cisa-kev" in selected:
        _run(fetch_kev, hours, resolved_cache)
    if "ghsa" in selected:
        eco = None if ghsa_ecosystem in (None, "*") else ghsa_ecosystem
        _run(fetch_ghsa, hours, eco, limit, gh_token, resolved_cache)
    if "bsi" in selected:
        _run(fetch_bsi, hours, limit, resolved_cache)
    if "euvd" in selected:
        _run(fetch_euvd, hours, resolved_cache)
    if "circl" in selected:
        _run(fetch_circl, hours, limit, resolved_cache)

    if advisories and merge:
        advisories = merge_advisories(advisories)

    if advisories:
        try:
            enrich_kev_crosscheck(advisories)
        except Exception:
            pass

    if epss and advisories:
        try:
            enrich_epss(advisories)
        except Exception:
            pass

    if enrich and advisories:
        try:
            enrich_deep_intel(advisories, max_cves=enrich_limit)
        except Exception:
            pass

    if advisories:
        assess_risk(advisories)

    if skip_incomplete and advisories:
        advisories = [a for a in advisories if not is_incomplete(a)]

    if skip_low and advisories:
        advisories = [a for a in advisories if a.risk.overall_rating != "LOW"]

    result = advisories_to_dicts(advisories)
    if out_path:
        save_json(result, out_path)
    return result


def get_cves_json(
    hours: int = 24,
    sources: Optional[list[str]] = None,
    ghsa_ecosystem: Optional[str] = None,
    limit: int = 50,
    nvd_key: Optional[str] = None,
    ghsa_token: Optional[str] = None,
    epss: bool = True,
    enrich: bool = True,
    enrich_limit: int = 200,
    merge: bool = True,
    skip_incomplete: bool = False,
    skip_low: bool = False,
    indent: int = 2,
    cache_dir: Optional[Path] = DEFAULT_CACHE_DIR,
    use_cache: bool = True,
    reset_cache: bool = False,
) -> str:
    """Collect CVEs silently and return the formatted JSON string as a variable."""
    data = collect_cves(
        hours=hours,
        sources=sources,
        ghsa_ecosystem=ghsa_ecosystem,
        limit=limit,
        nvd_key=nvd_key,
        ghsa_token=ghsa_token,
        epss=epss,
        enrich=enrich,
        enrich_limit=enrich_limit,
        merge=merge,
        skip_incomplete=skip_incomplete,
        skip_low=skip_low,
        cache_dir=cache_dir,
        use_cache=use_cache,
        reset_cache=reset_cache,
    )
    return json.dumps(data, indent=indent, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Watch public CVE sources, enrich exploit intel, and rate risk across 4 dimensions.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--hours", type=int, default=24,
                        help="look-back window in hours (default: 24, applied to all sources)")
    parser.add_argument("--nvd",   action="store_true", help="fetch from NVD")
    parser.add_argument("--kev",   action="store_true", help="fetch CISA KEV")
    parser.add_argument("--ghsa",  nargs="?", const="*", metavar="ECOSYSTEM",
                        help="fetch GitHub Security Advisories, optionally filter by ecosystem "
                             "(pip, npm, go, maven, nuget, rubygems, composer, …)")
    parser.add_argument("--bsi",   action="store_true", help="fetch BSI CERT-Bund advisories")
    parser.add_argument("--euvd",  action="store_true", help="fetch ENISA EUVD advisories")
    parser.add_argument("--circl", action="store_true", help="fetch CIRCL Vulnerability-Lookup")
    parser.add_argument("--no-epss", action="store_true",
                        help="skip EPSS score enrichment")
    parser.add_argument("--no-enrich", action="store_true",
                        help="skip deep CVE.org (SSVC) & PoC-in-GitHub enrichment")
    parser.add_argument("--enrich-limit", type=int, default=200,
                        help="max unique CVEs for deep CVE.org/PoC enrichment (default: 200, 0 = unlimited)")
    parser.add_argument("--no-merge", action="store_true",
                        help="do not deduplicate/merge identical CVE IDs across sources")
    parser.add_argument("--skip-incomplete", action="store_true",
                        help="skip entries with almost no actionable information "
                             "(e.g. UNKNOWN rating and missing description/CVSS/affected products)")
    parser.add_argument("--skip-low", action="store_true",
                        help="skip advisories with LOW overall risk rating")
    parser.add_argument("--nvd-key", default=None,
                        help="NVD API key (or set NVD_API_KEY env var) — raises rate limit")
    parser.add_argument("--ghsa-token", default=None,
                        help="GitHub token (or GITHUB_TOKEN env var) — raises GHSA rate limit")
    parser.add_argument("--out", metavar="FILE",
                        help="write results to a JSON file (prints JSON to stdout if omitted)")
    parser.add_argument("--limit", type=int, default=50,
                        help="max records per source (default: 50)")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR,
                        help=f"directory for local raw source JSON snapshots (default: {DEFAULT_CACHE_DIR})")
    parser.add_argument("--no-cache", action="store_true",
                        help="disable local raw source JSON caching/diffing and process all fetched CVEs")
    parser.add_argument("--reset-cache", action="store_true",
                        help="clear local raw source JSON snapshots before fetching")
    args = parser.parse_args(argv)

    selected = []
    if args.nvd:
        selected.append("nvd")
    if args.kev:
        selected.append("kev")
    if args.ghsa is not None:
        selected.append("ghsa")
    if args.bsi:
        selected.append("bsi")
    if args.euvd:
        selected.append("euvd")
    if args.circl:
        selected.append("circl")

    result = collect_cves(
        hours=args.hours,
        sources=selected or None,
        ghsa_ecosystem=None if args.ghsa in (None, "*") else args.ghsa,
        limit=args.limit,
        nvd_key=args.nvd_key,
        ghsa_token=args.ghsa_token,
        epss=not args.no_epss,
        enrich=not args.no_enrich,
        enrich_limit=args.enrich_limit,
        merge=not args.no_merge,
        skip_incomplete=args.skip_incomplete,
        skip_low=args.skip_low,
        out_path=args.out,
        cache_dir=args.cache_dir,
        use_cache=not args.no_cache,
        reset_cache=args.reset_cache,
    )

    if not args.out:
        print(json.dumps(result, indent=2, ensure_ascii=False))

    return 0 if (result or not args.no_cache) else 1


if __name__ == "__main__":
    sys.exit(main())
