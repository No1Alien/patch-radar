"""Softwareliste mit CVE-Meldungen abgleichen, ohne Netzwerkzugriff.

Aufruf: python3 matcher.py software.json cves.json ergebnis.json
Optional: --aliases aliases.json
Versionsbereiche werden in dieser ersten Version NICHT geprüft.
"""

import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path
from tempfile import NamedTemporaryFile


def _reject_non_standard_json(constant):
    raise ValueError(f"Ungültiger JSON-Wert: {constant}")


def load_json(path):
    with Path(path).open(encoding="utf-8-sig") as file:
        return json.load(file, parse_constant=_reject_non_standard_json)


def normalize(text):
    """Schreibweise vereinheitlichen; bedeutungsvolle Satzzeichen behalten."""
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def require_text(record, field, location):
    if not isinstance(record, dict):
        raise ValueError(f"{location}: Ein JSON-Objekt wird erwartet.")
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{location}: '{field}' muss ein nicht leerer Text sein.")
    return value


def records_from(data, wrapper):
    """Eine Liste direkt oder aus einem vereinbarten übergeordneten Feld lesen."""
    records = data.get(wrapper) if isinstance(data, dict) else data
    if not isinstance(records, list):
        raise ValueError(f"Erwartet: JSON-Liste oder Objekt mit Liste '{wrapper}'.")
    return records


def product_key(record, vendor_field, location):
    return (
        normalize(require_text(record, vendor_field, location)),
        normalize(require_text(record, "product", location)),
    )


def build_aliases(entries):
    """Explizite Zuordnungen von Hersteller UND Produkt laden."""
    if not isinstance(entries, list):
        raise ValueError("Die Alias-Datei muss eine JSON-Liste enthalten.")
    aliases = {}
    for index, entry in enumerate(entries):
        location = f"aliases[{index}]"
        original = product_key(entry, "vendor", location)
        target = (
            normalize(require_text(entry, "canonical_vendor", location)),
            normalize(require_text(entry, "canonical_product", location)),
        )
        if original in aliases and aliases[original] != target:
            raise ValueError(f"{location}: Widersprüchliche Alias-Zuordnung.")
        aliases[original] = target
    for target in aliases.values():
        if target in aliases and aliases[target] != target:
            raise ValueError("Alias-Ketten sind nicht erlaubt: direkt auf den Zielnamen abbilden.")
    return aliases


def find_matches(software_list, cve_list, aliases=None):
    """Eine Liste von möglichen Treffern erzeugen. Eingaben bleiben unverändert.

    CVEs: entweder cve_id/vendor/product oder CISA-Felder
    cveID/vendorProject/product. Rohe NVD-Datensätze benötigen einen Adapter.
    """
    if not isinstance(software_list, list) or not isinstance(cve_list, list):
        raise ValueError("Beide Eingaben müssen Listen sein.")
    aliases = {} if aliases is None else aliases
    if not isinstance(aliases, dict):
        raise ValueError("Aliasse müssen ein Wörterbuch aus build_aliases() sein.")

    # CVEs nach Hersteller und Produkt gruppieren. Ein Produkt hat oft mehrere CVEs.
    cve_index = {}
    for index, cve in enumerate(cve_list):
        location = f"cves[{index}]"
        if not isinstance(cve, dict):
            raise ValueError(f"{location}: Ein JSON-Objekt wird erwartet.")
        if cve.get("cve_id") is not None:
            id_field, vendor_field = "cve_id", "vendor"
        elif cve.get("cveID") is not None:
            id_field, vendor_field = "cveID", "vendorProject"
        elif "cve_id" in cve:
            id_field, vendor_field = "cve_id", "vendor"
        elif "cveID" in cve:
            id_field, vendor_field = "cveID", "vendorProject"
        else:
            raise ValueError(f"{location}: CVE-Format unbekannt; cve_id oder cveID fehlt.")
        cve_id = require_text(cve, id_field, location).strip().upper()
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve_id):
            raise ValueError(f"{location}: Ungültige CVE-ID: {cve_id!r}")
        raw_key = product_key(cve, vendor_field, location)
        key = aliases.get(raw_key, raw_key)
        cve_index.setdefault(key, []).append((cve_id, cve, raw_key))

    matches = []
    for index, software in enumerate(software_list):
        location = f"software[{index}]"
        require_text(software, "system_id", location)
        raw_key = product_key(software, "vendor", location)
        version = software.get("version")
        if version is not None and not isinstance(version, str):
            raise ValueError(f"{location}: 'version' muss Text oder null sein.")
        key = aliases.get(raw_key, raw_key)

        for cve_id, cve, cve_raw_key in cve_index.get(key, []):
            used_alias = raw_key != cve_raw_key
            method = "explicit_alias" if used_alias else "normalized_exact"
            reason = (
                "Hersteller und Produkt stimmen nach einer expliziten Alias-Zuordnung überein."
                if used_alias else
                "Hersteller und Produkt stimmen nach Vereinheitlichung von Schreibweise und Leerzeichen überein."
            )
            matches.append({
                "cve_id": cve_id,
                "software_record_index": index,
                "software": software,
                "cve": cve,
                "match_method": method,
                "match_reason": reason,
                "match_status": "potentially_affected",
                "version_status": "not_checked",
            })

    return matches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("software", type=Path)
    parser.add_argument("cves", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--aliases", type=Path)
    args = parser.parse_args()

    temporary = None
    try:
        inputs = [args.software, args.cves] + ([args.aliases] if args.aliases else [])
        if args.output.resolve() in [path.resolve() for path in inputs]:
            raise ValueError("Die Ausgabe darf keine Eingabedatei überschreiben.")
        software = records_from(load_json(args.software), "software")
        cve_data = load_json(args.cves)
        cves = records_from(cve_data, "vulnerabilities")
        aliases = build_aliases(load_json(args.aliases)) if args.aliases else {}
        matches = find_matches(software, cves, aliases)
        matched_indices = {match["software_record_index"] for match in matches}
        result = {
            "schema_version": "1.0",
            "summary": {
                "software_records": len(software),
                "cve_records": len(cves),
                "matches": len(matches),
                "software_records_without_product_match": len(software) - len(matched_indices),
            },
            "input_files": {"software": str(args.software), "cves": str(args.cves)},
            "cve_catalog_metadata": (
                {key: value for key, value in cve_data.items() if key != "vulnerabilities"}
                if isinstance(cve_data, dict) else {}
            ),
            "scope": "Produktabgleich; Versionsbetroffenheit ungeprüft. Kein Treffer bedeutet keine Entwarnung.",
            "matches": matches,
        }
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.output.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump(result, file, ensure_ascii=False, indent=2, allow_nan=False)
            file.write("\n")
        temporary.replace(args.output)
        temporary = None
        print(f"{len(matches)} mögliche Treffer; Ausgabe: {args.output}")
        return 0
    except (OSError, UnicodeError, ValueError) as error:
        print(f"Fehler: {error}", file=sys.stderr)
        return 1
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
