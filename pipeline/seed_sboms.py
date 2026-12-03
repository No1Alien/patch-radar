#!/usr/bin/env python3
"""Seed CycloneDX SBOM JSON files into MongoDB (idempotent upsert by name + version).

Usage:
    python3 pipeline/seed_sboms.py
    python3 pipeline/seed_sboms.py data/sboms --mongo-uri mongodb://mongodb:27017
"""

import argparse
from pathlib import Path
import sys
from typing import Optional

_PIPELINE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _PIPELINE_DIR.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.append(str(_PIPELINE_DIR))

from matcher import load_json
from shared.mongo_store import (
    DEFAULT_MONGO_DB,
    DEFAULT_MONGO_TIMEOUT,
    DEFAULT_MONGO_URI,
    DEFAULT_SBOM_COLLECTION,
    ensure_indexes,
    resolve_mongo_db,
    resolve_sbom_collection,
    upsert_sbom_to_mongo,
)


DEFAULT_SBOM_DIR = _PROJECT_ROOT / "data" / "sboms"


def seed_sboms(
    source: Path,
    *,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
    retries: int = 3,
    create_indexes: bool = True,
) -> list[dict]:
    """Load one SBOM file or all `*.cdx.json` files in a directory and upsert them into MongoDB."""
    target = Path(source)
    if target.is_dir():
        files = sorted(target.glob("*.cdx.json"))
        if not files:
            raise ValueError(f"No *.cdx.json files found in {target}")
    elif target.is_file():
        files = [target]
    else:
        raise ValueError(f"SBOM source path does not exist: {target}")

    if create_indexes:
        ensure_indexes(
            mongo_uri=mongo_uri,
            db_name=db_name,
            sbom_collection=collection_name,
            timeout=timeout,
            retries=retries,
        )

    results = []
    for sbom_path in files:
        sbom = load_json(sbom_path)
        res = upsert_sbom_to_mongo(
            sbom,
            mongo_uri=mongo_uri,
            db_name=db_name,
            collection_name=collection_name,
            timeout=timeout,
            retries=retries,
        )
        results.append(res)
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "source",
        nargs="?",
        type=Path,
        default=DEFAULT_SBOM_DIR,
        help=f"Directory of *.cdx.json files or single SBOM JSON file (default: {DEFAULT_SBOM_DIR})",
    )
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
        help=f"MongoDB SBOM collection (default: MONGO_SBOM_COLLECTION env var or {DEFAULT_SBOM_COLLECTION})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_MONGO_TIMEOUT,
        help=f"MongoDB timeout in seconds (default: {DEFAULT_MONGO_TIMEOUT})",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=5,
        help="Number of MongoDB retry attempts on startup/transient errors (default: 5)",
    )
    args = parser.parse_args(argv)

    try:
        results = seed_sboms(
            args.source,
            mongo_uri=args.mongo_uri,
            db_name=args.mongo_db,
            collection_name=args.sbom_collection,
            timeout=args.timeout,
            retries=args.retries,
        )
        db = resolve_mongo_db(args.mongo_db)
        col = resolve_sbom_collection(args.sbom_collection)
        print(f"Upserted {len(results)} SBOM(s) into mongodb://{db}/{col}")
        return 0
    except (OSError, RuntimeError, UnicodeError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
