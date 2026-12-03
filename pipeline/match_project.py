"""Offline-Produktabgleich für CycloneDX-SBOMs und den Watcher-Export cve.json."""

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import unquote, urlsplit

from matcher import build_aliases, load_json, normalize, require_text


ECOSYSTEMS = {"maven": "maven", "npm": "npm", "pip": "pypi", "pypi": "pypi"}
SYSTEM_FIELDS = (
    "environment", "internet_facing", "criticality", "business_process", "owner_team",
    "last_patch", "maintenance_window", "approval_required",
)
ADVISORY_FIELDS = (
    "source", "sources", "description", "severity", "published", "last_updated",
    "cvss_score", "epss_score", "in_kev", "ransomware_use", "euvd_exploited",
)
LINK_PATHS = {
    "nvd.nist.gov": r"/vuln/detail/CVE-[0-9]{4}-[0-9]+/?",
    "github.com": r"/advisories/GHSA-[a-z0-9-]+/?",
    "vulnerability.circl.lu": r"/vuln/(?:CVE|GHSA)-[a-zA-Z0-9-]+/?",
    "euvd.enisa.europa.eu": r"/vulnerability/(?:EUVD|CVE)-[0-9]{4}-[0-9]+/?",
    "www.cve.org": r"/CVERecord/?",
}


def identity(vendor, product):
    if not isinstance(vendor, str) or not isinstance(product, str):
        return None
    values = normalize(vendor), normalize(product)
    unknown = {"", "*", "-", "?", "n/a", "unknown", "unspecified"}
    return values if not any(value in unknown for value in values) else None


def cpe_identity(cpe):
    # The watcher's NVD export presents underscores in CPE names as spaces.
    if not isinstance(cpe, str) or "\\" in cpe:
        return None  # Do not approximate escaped CPE identifiers.
    parts = cpe.split(":")
    if len(parts) != 13 or parts[:3] != ["cpe", "2.3", "a"]:
        return None
    if any(ch in parts[3] + parts[4] for ch in "*?"):
        return None
    return identity(parts[3].replace("_", " "), parts[4].replace("_", " "))


def package_identity(purl):
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    path = purl[4:].split("#", 1)[0].split("?", 1)[0]
    ecosystem, sep, package = path.partition("/")
    if not sep or ecosystem not in {"maven", "npm", "pypi"}:
        return None
    if "@" in package.rsplit("/", 1)[-1]:
        package = package.rsplit("@", 1)[0]
    package = unquote(package)
    if ecosystem == "maven":
        namespace, sep, name = package.rpartition("/")
        if not sep or not namespace or not name or "/" in namespace:
            return None
        package = f"{namespace}:{name}"
    return ecosystem, package_identity_name(ecosystem, package) if package else ""


def package_identity_name(ecosystem, package):
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", normalize(package))
    return package.strip()  # Preserve Maven namespaces and npm scopes.


def source_url(value):
    if not isinstance(value, str):
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    pattern = LINK_PATHS.get(parts.netloc.lower())
    if parts.scheme != "https" or not pattern or not re.fullmatch(pattern, parts.path):
        return None
    if parts.netloc.lower() == "www.cve.org":
        if not re.fullmatch(r"id=CVE-[0-9]{4}-[0-9]+", parts.query):
            return None
        return parts._replace(fragment="").geturl()
    return parts._replace(query="", fragment="").geturl()


def iter_sboms(payload):
    if not isinstance(payload, dict):
        raise ValueError("Softwarebestand muss ein SBOM- oder API-Objekt sein.")
    if "sboms" in payload:
        entries = payload["sboms"]
        if not isinstance(entries, list):
            raise ValueError("GET /sboms: 'sboms' muss eine Liste sein.")
        for entry in entries:
            if not isinstance(entry, dict) or "sbom" not in entry:
                raise ValueError("GET /sboms: SBOM-Eintrag ohne 'sbom'.")
            yield entry["sbom"]
    else:
        yield payload


def inventory_from(payloads, system_context=None):
    inventory = []
    apps = set()
    for payload in payloads:
        for bom in iter_sboms(payload):
            if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
                raise ValueError("Im Softwarebestand wird CycloneDX erwartet.")
            metadata = bom.get("metadata")
            app = metadata.get("component") if isinstance(metadata, dict) else None
            name = require_text(app, "name", "metadata.component")
            version = require_text(app, "version", "metadata.component")
            app_id = f"{name}@{version}"
            if app_id in apps:
                raise ValueError(f"Doppelte SBOM für {app_id}; nur eine Kopie übergeben.")
            apps.add(app_id)
            context = (system_context or {}).get(app_id, {})
            if not isinstance(context, dict):
                raise ValueError(f"Systemkontext für {app_id} muss ein Objekt sein.")
            if context.get("internet_facing") is not None and type(context["internet_facing"]) is not bool:
                raise ValueError(f"Systemkontext für {app_id}: internet_facing muss true, false oder null sein.")
            more = bom.get("components", [])
            if not isinstance(more, list):
                raise ValueError(f"{app_id}: 'components' muss eine Liste sein.")
            for component in more:
                product = require_text(component, "name", f"{app_id}: Komponente")
                supplier = component.get("supplier")
                vendor = supplier.get("name") if isinstance(supplier, dict) else None
                component_version = component.get("version")
                if component_version is not None and not isinstance(component_version, str):
                    raise ValueError(f"{app_id}: Komponentenversion muss Text oder null sein.")
                inventory.append({
                    "system_id": app_id, "application": name, "application_version": version,
                    "product": product, "version": component_version, "vendor": vendor,
                    "component_ref": component.get("bom-ref"), "purl": component.get("purl"),
                    "cpe": component.get("cpe"),
                    **{field: context.get(field) for field in SYSTEM_FIELDS},
                })
    return inventory, apps


def component_keys(component, aliases):
    keys = {}
    for pair, method in (
        (cpe_identity(component["cpe"]), "cpe_product"),
        (identity(component["vendor"], component["product"]), "vendor_product"),
    ):
        if pair:
            canonical = aliases.get(pair, pair)
            keys.setdefault(("vendor", *canonical), "explicit_alias" if pair != canonical else method)
    package = package_identity(component["purl"])
    if package and package[1]:
        keys[("package", *package)] = "ecosystem_package"
    return keys


def index_advisories(advisories, aliases):
    by_product = defaultdict(list)
    without_identity = 0
    for row, cve in enumerate(advisories):
        cve_id = require_text(cve, "cve_id", f"cve[{row}]").strip()
        if not isinstance(cve.get("affected"), list):
            raise ValueError(f"cve[{row}]: 'affected' muss eine Liste sein (Watcher-Format).")
        sources = cve.get("sources")
        known_ghsa = (
            cve.get("source") == "GHSA" or (isinstance(sources, list) and "GHSA" in sources)
        )
        had_identity = False
        for entry in cve["affected"]:
            if not isinstance(entry, dict):
                raise ValueError(f"cve[{row}]: Produkthinweis muss ein Objekt sein.")
            name = entry.get("name")
            vendor = entry.get("vendor")
            pair = identity(vendor, name)
            if not pair:
                continue
            had_identity = True
            ecosystem = ECOSYSTEMS.get(pair[0]) if known_ghsa else None
            if ecosystem:
                key = ("package", ecosystem, package_identity_name(ecosystem, name))
                used_alias = False
            else:
                canonical = aliases.get(pair, pair)
                key = ("vendor", *canonical)
                used_alias = canonical != pair
            reported = entry.get("versions")
            versions = [v for v in reported if isinstance(v, str)] if isinstance(reported, list) else []
            by_product[key].append((row, cve_id, cve, entry, versions, used_alias))
        without_identity += not had_identity
    return by_product, without_identity


REASONS = {
    "cpe_product": "Hersteller und Produkt aus der CPE-Kennung passen zur Meldung.",
    "vendor_product": "Hersteller und Produkt stimmen überein.",
    "ecosystem_package": "Paketname und Paketökosystem stimmen überein.",
    "explicit_alias": "Hersteller und Produkt stimmen über eine hinterlegte Namensvariante überein.",
}


def match_project(payloads, advisories, aliases=None, system_context=None):
    if not isinstance(advisories, list):
        raise ValueError("Die Watcher-Datei cve.json muss eine JSON-Liste sein.")
    if system_context is not None and not isinstance(system_context, dict):
        raise ValueError("Die Systemkontext-Datei muss ein Objekt mit Anwendungskennungen als Schlüsseln sein.")
    aliases = aliases or {}
    inventory, apps = inventory_from(payloads, system_context)

    index, without_identity = index_advisories(advisories, aliases)
    hits = []
    usable = matched = 0
    for component in inventory:
        keys = component_keys(component, aliases)
        usable += bool(keys)
        # A single row can match via both an ecosystem and a vendor identifier.
        per_advisory = {}
        for key, method in keys.items():
            for row, cve_id, cve, entry, versions, used_alias in index.get(key, []):
                actual_method = "explicit_alias" if used_alias else method
                if row not in per_advisory:
                    per_advisory[row] = {
                        "software": component,
                        "cve_id": cve_id,
                        "cve": {
                            "cve_id": cve_id,
                            **{field: cve.get(field) for field in ADVISORY_FIELDS},
                            "source_url": source_url(cve.get("url")),
                        },
                        "match_method": actual_method,
                        "match_reason": REASONS[actual_method],
                        "match_status": "potentially_affected",
                        "version_status": "not_checked",
                        "affected_entries": [],
                    }
                evidence = {"vendor": entry["vendor"], "product": entry["name"], "reported_versions": versions}
                if evidence not in per_advisory[row]["affected_entries"]:
                    per_advisory[row]["affected_entries"].append(evidence)
        matched += bool(per_advisory)
        hits.extend(per_advisory.values())

    return {
        "schema_version": "1.0",
        "scope": "Produktabgleich für den gelieferten CVE-Ausschnitt. Versionen ungeprüft. Kein Treffer bedeutet keine Entwarnung.",
        "summary": {
            "applications": len(apps), "software_records": len(inventory), "cve_records": len(advisories),
            "advisories_without_matchable_product": without_identity,
            "components_without_matchable_identity": len(inventory) - usable,
            "components_without_product_match": len(inventory) - matched,
            "matches": len(hits),
        },
        "matches": hits,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("software", type=Path, help="SBOM-Ordner, einzelne SBOM oder JSON aus GET /sboms")
    parser.add_argument("cves", type=Path, help="Watcher-Export: cve.json")
    parser.add_argument("output", type=Path)
    parser.add_argument("--aliases", type=Path)
    parser.add_argument("--system-context", type=Path)
    args = parser.parse_args()
    temporary = None
    try:
        software = sorted(args.software.glob("*.cdx.json")) if args.software.is_dir() else [args.software]
        if not software:
            raise ValueError("Im Eingabeordner wurde keine *.cdx.json gefunden.")
        inputs = software + [args.cves] + [p for p in (args.aliases, args.system_context) if p]
        if args.output.resolve() in {path.resolve() for path in inputs}:
            raise ValueError("Die Ausgabe darf keine Eingabedatei überschreiben.")
        aliases = build_aliases(load_json(args.aliases)) if args.aliases else None
        context = load_json(args.system_context) if args.system_context else None
        report = match_project((load_json(p) for p in software), load_json(args.cves), aliases, context)
        report["input_files"] = {"software": [p.name for p in software], "cves": args.cves.name}
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.output.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump(report, file, ensure_ascii=False, indent=2, allow_nan=False)
            file.write("\n")
        temporary.replace(args.output)
        print(f"{report['summary']['matches']} mögliche Produkttreffer; Ausgabe: {args.output}")
        return 0
    except (OSError, ValueError) as error:
        print(f"Fehler: {error}", file=sys.stderr)
        return 1
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
