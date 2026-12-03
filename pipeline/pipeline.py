#!/usr/bin/env python3
"""End-to-end vulnerability pipeline: cve_watcher -> match_sboms -> generate_report -> MongoDB.

Collects recent CVEs from public sources, matches them against CycloneDX SBOMs
stored in MongoDB, generates a prioritized vulnerability remediation report, and
stores the resulting report document in MongoDB.

Usage (CLI):
    export OPENAI_API_KEY="sk-..."
    export MONGO_URI="mongodb://mongodb:27017"
    export MONGO_DB="patch_radar"
    python3 pipeline/pipeline.py --hours 24
    python3 pipeline/pipeline.py --hours 24 --out-dir ./output
    python3 pipeline/pipeline.py --hours 48 --skip-incomplete --skip-low --report-out output.json

Usage (Python):
    from pipeline.pipeline import run_pipeline

    result = run_pipeline(hours=24, skip_incomplete=True, out_dir="output")
    print(result.rendered_report)
"""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
from typing import Optional

_PIPELINE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _PIPELINE_DIR.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.append(str(_PIPELINE_DIR))

from cve_watcher import DEFAULT_CACHE_DIR, collect_cves, save_json
from generate_report import (
    DEFAULT_HTTP_TIMEOUT as REPORT_DEFAULT_TIMEOUT,
    DEFAULT_OPENAI_BASE_URL,
    DEFAULT_OPENAI_MODEL,
    call_openai_report,
    write_text_atomic,
)
from match_sboms import (
    match_cves_against_sboms,
    write_json_atomic,
)
from matcher import build_aliases, load_json
from shared.mongo_store import (
    DEFAULT_MONGO_DB,
    DEFAULT_MONGO_TIMEOUT,
    DEFAULT_MONGO_URI,
    DEFAULT_REPORT_COLLECTION,
    DEFAULT_SBOM_COLLECTION,
    resolve_mongo_db,
    resolve_report_collection,
    resolve_sbom_collection,
    save_report_to_mongo,
)


VALID_SOURCES = ("nvd", "kev", "ghsa", "bsi", "euvd", "circl")


def _default_cache_dir() -> Path:
    env_dir = (os.environ.get("CVE_CACHE_DIR") or "").strip()
    return Path(env_dir) if env_dir else DEFAULT_CACHE_DIR


@dataclass
class PipelineResult:
    """Artifacts produced by a single end-to-end pipeline run."""

    cves: list[dict]
    matches: dict
    report: dict
    rendered_report: str
    cve_path: Optional[Path] = None
    matches_path: Optional[Path] = None
    report_path: Optional[Path] = None
    upload_response: Optional[dict] = None


def _ensure_parent_dir(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def _log(message: str, quiet: bool = False) -> None:
    if not quiet:
        print(message, file=sys.stderr)


def upload_security_report(
    report: dict,
    *,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    filename: str = "output.json",
    timeout: int = DEFAULT_MONGO_TIMEOUT,
    retries: int = 3,
    skip_if_unchanged: bool = False,
    skip_empty_if_reports_exist: bool = False,
) -> dict:
    """Store the generated JSON security report in MongoDB."""
    return save_report_to_mongo(
        report,
        mongo_uri=mongo_uri,
        db_name=db_name,
        collection_name=collection_name,
        filename=filename,
        timeout=timeout,
        retries=retries,
        skip_if_unchanged=skip_if_unchanged,
        skip_empty_if_reports_exist=skip_empty_if_reports_exist,
    )


def run_pipeline(
    *,
    # Stage 1: cve_watcher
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
    cache_dir: Optional[Path] = None,
    use_cache: bool = True,
    reset_cache: bool = False,
    # MongoDB configuration
    mongo_uri: Optional[str] = None,
    mongo_db: Optional[str] = None,
    sbom_collection: Optional[str] = None,
    report_collection: Optional[str] = None,
    # Stage 2: match_sboms
    aliases_path: Optional[Path] = None,
    system_context_path: Optional[Path] = None,
    sbom_timeout: int = DEFAULT_MONGO_TIMEOUT,
    sbom_retries: int = 3,
    # Stage 3: generate_report (always JSON)
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    report_timeout: int = REPORT_DEFAULT_TIMEOUT,
    report_retries: int = 3,
    reference_date_utc: Optional[str] = None,
    # Stage 4: store report in MongoDB
    upload: bool = True,
    upload_timeout: int = DEFAULT_MONGO_TIMEOUT,
    upload_retries: int = 3,
    skip_if_unchanged: bool = False,
    skip_empty_if_reports_exist: bool = False,
    # Outputs
    out_dir: Optional[Path] = None,
    cve_out: Optional[Path] = None,
    matches_out: Optional[Path] = None,
    report_out: Optional[Path] = None,
    quiet: bool = False,
) -> PipelineResult:
    """Execute cve_watcher -> match_sboms (MongoDB) -> generate_report -> save to MongoDB."""
    resolved_dir = Path(out_dir) if out_dir is not None else None
    resolved_cache_dir = Path(cache_dir) if cache_dir is not None else _default_cache_dir()

    final_cve_out = Path(cve_out) if cve_out is not None else (resolved_dir / "cve.json" if resolved_dir else None)
    final_matches_out = (
        Path(matches_out) if matches_out is not None else (resolved_dir / "matches.json" if resolved_dir else None)
    )
    final_report_out = (
        Path(report_out)
        if report_out is not None
        else (resolved_dir / "output.json" if resolved_dir else Path("output.json"))
    )

    input_paths = {Path(p).resolve() for p in (aliases_path, system_context_path) if p is not None}
    output_paths = [p for p in (final_cve_out, final_matches_out, final_report_out) if p is not None]
    resolved_outputs = [p.resolve() for p in output_paths]
    if len(resolved_outputs) != len(set(resolved_outputs)):
        raise ValueError("Output file paths for CVEs, matches, and report must be distinct.")
    for out_p in resolved_outputs:
        if out_p in input_paths:
            raise ValueError(f"Output path must not overwrite an input file: {out_p}")

    total_stages = 4 if upload else 3
    resolved_db = resolve_mongo_db(mongo_db)
    resolved_sbom_col = resolve_sbom_collection(sbom_collection)
    resolved_report_col = resolve_report_collection(report_collection)

    # ------------------------------------------------------------------ #
    # Stage 1: Collect CVEs (cve_watcher)
    # ------------------------------------------------------------------ #
    _log(f"[1/{total_stages}] Collecting CVEs (hours={hours}, sources={sources or 'all'})...", quiet=quiet)
    cves = collect_cves(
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
        cache_dir=resolved_cache_dir,
        use_cache=use_cache,
        reset_cache=reset_cache,
    )
    if final_cve_out is not None:
        _ensure_parent_dir(final_cve_out)
        save_json(cves, str(final_cve_out))
        _log(f"      Collected {len(cves)} advisories -> {final_cve_out}", quiet=quiet)
    else:
        _log(f"      Collected {len(cves)} advisories", quiet=quiet)

    # ------------------------------------------------------------------ #
    # Stage 2: Match CVEs against SBOMs in MongoDB (match_sboms)
    # ------------------------------------------------------------------ #
    _log(
        f"[2/{total_stages}] Fetching SBOMs from MongoDB ({resolved_db}.{resolved_sbom_col}) "
        "and matching against collected CVEs...",
        quiet=quiet,
    )
    aliases = build_aliases(load_json(Path(aliases_path))) if aliases_path else None
    system_context = load_json(Path(system_context_path)) if system_context_path else None

    matches_data = match_cves_against_sboms(
        cves,
        aliases=aliases,
        system_context=system_context,
        mongo_uri=mongo_uri,
        db_name=mongo_db,
        collection_name=sbom_collection,
        timeout=sbom_timeout,
        retries=sbom_retries,
    )
    matches_data.setdefault("input_files", {})["cves"] = (
        final_cve_out.name if final_cve_out is not None else "cve_watcher (in-memory)"
    )

    match_count = matches_data.get("summary", {}).get("matches", len(matches_data.get("matches", [])))
    if final_matches_out is not None:
        _ensure_parent_dir(final_matches_out)
        write_json_atomic(matches_data, final_matches_out)
        _log(f"      Found {match_count} potential product matches -> {final_matches_out}", quiet=quiet)
    else:
        _log(f"      Found {match_count} potential product matches", quiet=quiet)

    # ------------------------------------------------------------------ #
    # Stage 3: Generate remediation report (generate_report)
    # ------------------------------------------------------------------ #
    _log(f"[3/{total_stages}] Generating vulnerability remediation report...", quiet=quiet)
    report = call_openai_report(
        matches_data,
        api_key=api_key,
        model=model,
        base_url=base_url,
        timeout=report_timeout,
        retries=report_retries,
        reference_date_utc=reference_date_utc,
    )

    rendered = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"

    _ensure_parent_dir(final_report_out)
    write_text_atomic(rendered, final_report_out)
    _log(
        f"      JSON report saved (Overall Severity {report['overall_severity_level']}/4) -> {final_report_out}",
        quiet=quiet,
    )

    # ------------------------------------------------------------------ #
    # Stage 4: Store JSON report in MongoDB
    # ------------------------------------------------------------------ #
    upload_resp = None
    if upload:
        _log(
            f"[4/{total_stages}] Saving JSON report to MongoDB ({resolved_db}.{resolved_report_col})...",
            quiet=quiet,
        )
        upload_resp = upload_security_report(
            report,
            mongo_uri=mongo_uri,
            db_name=mongo_db,
            collection_name=report_collection,
            filename=final_report_out.name,
            timeout=upload_timeout,
            retries=upload_retries,
            skip_if_unchanged=skip_if_unchanged,
            skip_empty_if_reports_exist=skip_empty_if_reports_exist,
        )
        if upload_resp.get("skipped"):
            _log(
                f"      Skipped saving report to MongoDB ({upload_resp.get('reason')})",
                quiet=quiet,
            )
        else:
            _log(
                f"      Saved report to MongoDB ({upload_resp['database']}.{upload_resp['collection']}, "
                f"id={upload_resp['inserted_id']})",
                quiet=quiet,
            )

    return PipelineResult(
        cves=cves,
        matches=matches_data,
        report=report,
        rendered_report=rendered,
        cve_path=final_cve_out,
        matches_path=final_matches_out,
        report_path=final_report_out,
        upload_response=upload_resp,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Output options
    out_group = parser.add_argument_group("Pipeline outputs")
    out_group.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Directory to write cve.json, matches.json, and output.json",
    )
    out_group.add_argument("--cve-out", type=Path, default=None, help="Explicit path for cve.json output")
    out_group.add_argument("--matches-out", type=Path, default=None, help="Explicit path for matches.json output")
    out_group.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Explicit path for final JSON report (default: output.json, or <out-dir>/output.json)",
    )
    out_group.add_argument("--quiet", action="store_true", help="Suppress progress messages on stderr")

    # MongoDB options
    mongo_group = parser.add_argument_group("MongoDB storage")
    mongo_group.add_argument(
        "--mongo-uri",
        default=None,
        help=f"MongoDB connection URI (default: MONGO_URI env var or {DEFAULT_MONGO_URI})",
    )
    mongo_group.add_argument(
        "--mongo-db",
        default=None,
        help=f"MongoDB database name (default: MONGO_DB env var or {DEFAULT_MONGO_DB})",
    )
    mongo_group.add_argument(
        "--sbom-collection",
        default=None,
        help=f"MongoDB collection for CycloneDX SBOMs (default: MONGO_SBOM_COLLECTION env var or {DEFAULT_SBOM_COLLECTION})",
    )
    mongo_group.add_argument(
        "--report-collection",
        default=None,
        help=(
            "MongoDB collection for generated security reports "
            f"(default: MONGO_REPORT_COLLECTION env var or {DEFAULT_REPORT_COLLECTION})"
        ),
    )

    # Stage 1: cve_watcher
    watch_group = parser.add_argument_group("Stage 1: cve_watcher")
    watch_group.add_argument("--hours", type=int, default=24, help="CVE look-back window in hours (default: 24)")
    watch_group.add_argument(
        "--sources",
        nargs="+",
        choices=VALID_SOURCES,
        default=None,
        help="Subset of CVE sources to query (default: all)",
    )
    watch_group.add_argument("--ghsa-ecosystem", default=None, help="Optional GHSA ecosystem filter (e.g. pip, npm, go)")
    watch_group.add_argument("--limit", type=int, default=50, help="Max CVE records per source (default: 50)")
    watch_group.add_argument("--nvd-key", default=None, help="NVD API key (or NVD_API_KEY env var)")
    watch_group.add_argument("--ghsa-token", default=None, help="GitHub token (or GITHUB_TOKEN env var)")
    watch_group.add_argument("--no-epss", action="store_true", help="Skip EPSS score enrichment")
    watch_group.add_argument("--no-enrich", action="store_true", help="Skip CVE.org SSVC & PoC-in-GitHub enrichment")
    watch_group.add_argument(
        "--enrich-limit",
        type=int,
        default=200,
        help="Max unique CVEs for deep enrichment (default: 200, 0 = unlimited)",
    )
    watch_group.add_argument("--no-merge", action="store_true", help="Do not deduplicate/merge CVE IDs across sources")
    watch_group.add_argument("--skip-incomplete", action="store_true", help="Drop incomplete advisories")
    watch_group.add_argument("--skip-low", action="store_true", help="Drop advisories with LOW overall risk rating")
    watch_group.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help=f"Directory for local raw source JSON snapshots (default: CVE_CACHE_DIR env var or {DEFAULT_CACHE_DIR})",
    )
    watch_group.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable local raw source JSON caching/diffing and handle all fetched CVEs",
    )
    watch_group.add_argument(
        "--reset-cache",
        action="store_true",
        help="Clear local raw source JSON snapshots before fetching",
    )

    # Stage 2: match_sboms
    match_group = parser.add_argument_group("Stage 2: match_sboms")
    match_group.add_argument("--aliases", type=Path, default=None, help="Optional aliases.json file")
    match_group.add_argument("--system-context", type=Path, default=None, help="Optional system context JSON file")
    match_group.add_argument(
        "--sbom-timeout",
        type=int,
        default=DEFAULT_MONGO_TIMEOUT,
        help=f"MongoDB timeout in seconds for reading SBOMs (default: {DEFAULT_MONGO_TIMEOUT})",
    )

    # Stage 3: generate_report
    report_group = parser.add_argument_group("Stage 3: generate_report")
    report_group.add_argument(
        "--model",
        default=None,
        help=f"OpenAI model name (default: OPENAI_MODEL env var or {DEFAULT_OPENAI_MODEL})",
    )
    report_group.add_argument(
        "--base-url",
        default=None,
        help=f"OpenAI API base URL (default: OPENAI_BASE_URL env var or {DEFAULT_OPENAI_BASE_URL})",
    )
    report_group.add_argument("--api-key", default=None, help="OpenAI API key (default: OPENAI_API_KEY env var)")
    report_group.add_argument(
        "--report-timeout",
        type=int,
        default=REPORT_DEFAULT_TIMEOUT,
        help=f"HTTP timeout in seconds for OpenAI API (default: {REPORT_DEFAULT_TIMEOUT})",
    )
    report_group.add_argument(
        "--reference-date",
        default=None,
        help="Optional UTC reference date (YYYY-MM-DD) for SLA deadline calculation",
    )

    # Stage 4: save report to MongoDB
    upload_group = parser.add_argument_group("Stage 4: save security report to MongoDB")
    upload_group.add_argument(
        "--no-upload",
        action="store_true",
        help="Skip storing the JSON report in MongoDB",
    )
    upload_group.add_argument(
        "--upload-timeout",
        type=int,
        default=DEFAULT_MONGO_TIMEOUT,
        help=f"MongoDB timeout in seconds for storing the report (default: {DEFAULT_MONGO_TIMEOUT})",
    )

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        run_pipeline(
            hours=args.hours,
            sources=args.sources,
            ghsa_ecosystem=args.ghsa_ecosystem,
            limit=args.limit,
            nvd_key=args.nvd_key,
            ghsa_token=args.ghsa_token,
            epss=not args.no_epss,
            enrich=not args.no_enrich,
            enrich_limit=args.enrich_limit,
            merge=not args.no_merge,
            skip_incomplete=args.skip_incomplete,
            skip_low=args.skip_low,
            cache_dir=args.cache_dir,
            use_cache=not args.no_cache,
            reset_cache=args.reset_cache,
            mongo_uri=args.mongo_uri,
            mongo_db=args.mongo_db,
            sbom_collection=args.sbom_collection,
            report_collection=args.report_collection,
            aliases_path=args.aliases,
            system_context_path=args.system_context,
            sbom_timeout=args.sbom_timeout,
            api_key=args.api_key,
            model=args.model,
            base_url=args.base_url,
            report_timeout=args.report_timeout,
            reference_date_utc=args.reference_date,
            upload=not args.no_upload,
            upload_timeout=args.upload_timeout,
            out_dir=args.out_dir,
            cve_out=args.cve_out,
            matches_out=args.matches_out,
            report_out=args.report_out,
            quiet=args.quiet,
        )
        return 0
    except (OSError, RuntimeError, UnicodeError, ValueError) as error:
        print(f"Fehler: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
