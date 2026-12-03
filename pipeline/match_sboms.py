#!/usr/bin/env python3
"""Match a cve.json export from cve_watcher.py against CycloneDX SBOMs stored in MongoDB.

Usage:
    # Step 1 (watch): python3 pipeline/cve_watcher.py --hours 24 --out cve.json
    # Step 2 (match): python3 pipeline/match_sboms.py cve.json matches.json

MongoDB configuration (CLI flags override environment variables):
    MONGO_URI (or MONGODB_URI): MongoDB connection URI (default: mongodb://localhost:27017)
    MONGO_DB (or MONGODB_DB): Database name (default: patch_radar)
    MONGO_SBOM_COLLECTION: SBOM collection name (default: sboms)
"""

import argparse
import json
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
from typing import Optional

_PIPELINE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _PIPELINE_DIR.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.append(str(_PIPELINE_DIR))

from match_project import iter_sboms, match_project
from matcher import build_aliases, load_json
from shared.mongo_store import (
    DEFAULT_MONGO_DB,
    DEFAULT_MONGO_TIMEOUT,
    DEFAULT_MONGO_URI,
    DEFAULT_SBOM_COLLECTION,
    fetch_sboms_from_mongo,
    resolve_mongo_db,
    resolve_sbom_collection,
)


def fetch_sboms(
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
    retries: int = 3,
) -> dict:
    """Fetch CycloneDX SBOMs from MongoDB with retry/backoff."""
    return fetch_sboms_from_mongo(
        mongo_uri=mongo_uri,
        db_name=db_name,
        collection_name=collection_name,
        timeout=timeout,
        retries=retries,
    )


def extract_sbom_system_context(payload: dict, overrides: Optional[dict] = None) -> dict:
    """Build per-application system_context from SBOM properties, overridden by `overrides`."""
    if overrides is not None and not isinstance(overrides, dict):
        raise ValueError("Die Systemkontext-Datei muss ein Objekt mit Anwendungskennungen als Schlüsseln sein.")

    merged: dict[str, dict] = {}
    for bom in iter_sboms(payload):
        if not isinstance(bom, dict):
            continue
        meta = bom.get("metadata")
        app = meta.get("component") if isinstance(meta, dict) else None
        if not isinstance(app, dict):
            continue
        name = app.get("name")
        version = app.get("version")
        if not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip():
            continue
        app_id = f"{name}@{version}"
        props = {
            p["name"]: p["value"]
            for p in (app.get("properties") or [])
            if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str)
        }
        ctx: dict = {}
        if props.get("cgi:business-process:name"):
            ctx["business_process"] = props["cgi:business-process:name"]
        if props.get("cgi:maintenance-window"):
            ctx["maintenance_window"] = props["cgi:maintenance-window"]
        if props.get("cgi:responsible-team"):
            ctx["owner_team"] = props["cgi:responsible-team"]
        reach = (props.get("cgi:internet-reachability") or "").strip().lower()
        if reach in ("true", "false"):
            ctx["internet_facing"] = reach == "true"
        if ctx:
            merged[app_id] = ctx

    for app_id, ctx in (overrides or {}).items():
        if not isinstance(ctx, dict):
            merged[app_id] = ctx
        else:
            combined = dict(merged.get(app_id, {}))
            combined.update(ctx)
            merged[app_id] = combined

    return merged


def match_cves_against_sboms(
    advisories: list[dict],
    aliases: Optional[dict] = None,
    system_context: Optional[dict] = None,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
    retries: int = 3,
) -> dict:
    """Fetch SBOMs from MongoDB and match them against `advisories`."""
    sboms_payload = fetch_sboms(
        mongo_uri=mongo_uri,
        db_name=db_name,
        collection_name=collection_name,
        timeout=timeout,
        retries=retries,
    )
    effective_context = extract_sbom_system_context(sboms_payload, overrides=system_context)
    report = match_project(
        [sboms_payload],
        advisories,
        aliases=aliases,
        system_context=effective_context or None,
    )
    resolved_db = resolve_mongo_db(db_name)
    resolved_collection = resolve_sbom_collection(collection_name)
    report["input_files"] = {"software": f"mongodb://{resolved_db}/{resolved_collection}"}
    return report


def write_json_atomic(data: object, output_path: Path) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output_path.parent, delete=False) as fh:
            temporary = Path(fh.name)
            json.dump(data, fh, ensure_ascii=False, indent=2, allow_nan=False)
            fh.write("\n")
        temporary.replace(output_path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "cves",
        nargs="?",
        type=Path,
        default=Path("cve.json"),
        help="Path to cve.json produced by cve_watcher.py (default: cve.json)",
    )
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        default=None,
        help="Output JSON file path (prints to stdout if omitted)",
    )
    parser.add_argument("--aliases", type=Path, default=None, help="Optional aliases.json file")
    parser.add_argument("--system-context", type=Path, default=None, help="Optional system context JSON file")
    parser.add_argument(
        "--mongo-uri",
        default=None,
        help=f"MongoDB connection URI (default: MONGO_URI env var or {DEFAULT_MONGO_URI})",
    )
    parser.add_argument(
        "--mongo-db",
        default=None,
        help=f"MongoDB database name (default: MONGO_DB env var or {DEFAULT_MONGO_DB})",
    )
    parser.add_argument(
        "--sbom-collection",
        default=None,
        help=f"MongoDB collection containing SBOMs (default: MONGO_SBOM_COLLECTION env var or {DEFAULT_SBOM_COLLECTION})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_MONGO_TIMEOUT,
        help=f"MongoDB timeout in seconds (default: {DEFAULT_MONGO_TIMEOUT})",
    )
    args = parser.parse_args(argv)

    try:
        inputs = [args.cves] + [p for p in (args.aliases, args.system_context) if p]
        if args.output and args.output.resolve() in {p.resolve() for p in inputs}:
            raise ValueError("Die Ausgabe darf keine Eingabedatei überschreiben.")

        advisories = load_json(args.cves)
        aliases = build_aliases(load_json(args.aliases)) if args.aliases else None
        context = load_json(args.system_context) if args.system_context else None

        report = match_cves_against_sboms(
            advisories,
            aliases=aliases,
            system_context=context,
            mongo_uri=args.mongo_uri,
            db_name=args.mongo_db,
            collection_name=args.sbom_collection,
            timeout=args.timeout,
        )
        report["input_files"]["cves"] = args.cves.name

        if args.output:
            write_json_atomic(report, args.output)
            print(f"{report['summary']['matches']} mögliche Produkttreffer; Ausgabe: {args.output}")
        else:
            print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    except (OSError, RuntimeError, UnicodeError, ValueError) as error:
        print(f"Fehler: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
