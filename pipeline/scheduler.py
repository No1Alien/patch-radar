#!/usr/bin/env python3
"""Long-running backend scheduler for Patch Radar.

On startup:
  1. Seeds CycloneDX SBOMs into MongoDB (idempotent upsert, enabled by default).
  2. Runs the vulnerability pipeline immediately and then every
     `PIPELINE_INTERVAL_SECONDS` seconds (default: 600 = 10 minutes) for as long
     as the container stays running.
  3. Between scheduled ticks, polls MongoDB (`pipeline_runs` collection) every few
     seconds so manual triggers from the frontend UI start almost immediately.

Handles SIGTERM/SIGINT gracefully so `docker stop` / `podman stop` exits promptly.
"""

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import signal
import sys
import threading
import time
from typing import Optional

_PIPELINE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _PIPELINE_DIR.parent
if str(_PROJECT_ROOT) in sys.path:
    sys.path.remove(str(_PROJECT_ROOT))
sys.path.insert(0, str(_PROJECT_ROOT))
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.append(str(_PIPELINE_DIR))

from pipeline.pipeline import run_pipeline
from pipeline.seed_sboms import DEFAULT_SBOM_DIR, seed_sboms
from shared.mongo_store import claim_next_pipeline_run, finish_pipeline_run


DEFAULT_INTERVAL_SECONDS = 600  # 10 minutes
DEFAULT_POLL_SECONDS = 3


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


def _log(message: str) -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[{stamp}] [backend-scheduler] {message}", file=sys.stderr, flush=True)


def _execute_manual_job(job: dict, *, out_dir: Optional[Path]) -> None:
    run_id = job.get("_raw_id", job.get("id"))
    hours = int(job.get("hours") or 24)
    use_cache = bool(job.get("use_cache", False))
    skip_incomplete = bool(job.get("skip_incomplete", True))
    skip_low = bool(job.get("skip_low", False))

    _log(
        f"Executing manual pipeline trigger (id={job.get('id')}, hours={hours}, "
        f"use_cache={use_cache}, requested_by={job.get('requested_by')})..."
    )
    try:
        result = run_pipeline(
            hours=hours,
            skip_incomplete=skip_incomplete,
            skip_low=skip_low,
            use_cache=use_cache,
            out_dir=out_dir,
            skip_if_unchanged=False,
            skip_empty_if_reports_exist=True,
        )
        matches_count = (result.matches.get("summary") or {}).get("matches", len(result.matches.get("matches") or []))
        findings_count = len(result.report.get("findings") or [])
        severity = result.report.get("overall_severity_level")
        upload_resp = result.upload_response or {}
        summary = {
            "cves": len(result.cves),
            "matches": matches_count,
            "findings": findings_count,
            "overall_severity_level": severity,
            "report_name": upload_resp.get("name"),
            "report_skipped": bool(upload_resp.get("skipped", False)),
        }
        finish_pipeline_run(run_id, status="completed", summary=summary)
        _log(
            f"Manual pipeline run completed (matches={matches_count}, "
            f"findings={findings_count}, severity={severity}/4)."
        )
    except Exception as err:
        _log(f"Manual pipeline run failed: {err}")
        try:
            finish_pipeline_run(run_id, status="failed", error=str(err))
        except Exception as finish_err:
            _log(f"Failed to record manual run error in MongoDB: {finish_err}")


def run_scheduler(
    *,
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
    poll_seconds: int = DEFAULT_POLL_SECONDS,
    seed: bool = True,
    seed_dir: Path = DEFAULT_SBOM_DIR,
    seed_retries: int = 10,
    hours: int = 24,
    skip_incomplete: bool = True,
    skip_low: bool = False,
    use_cache: bool = True,
    out_dir: Optional[Path] = None,
    once: bool = False,
    stop_event: Optional[threading.Event] = None,
) -> int:
    """Run SBOM seeding + periodic & manually triggered pipeline executions until `stop_event` is set."""
    if interval_seconds < 1:
        raise ValueError("interval_seconds must be >= 1")

    stop = stop_event or threading.Event()
    seeded = not seed
    run_number = 0
    effective_poll = max(1, min(int(poll_seconds), int(interval_seconds)))

    _log(
        f"Starting backend scheduler (interval={interval_seconds}s, poll={effective_poll}s, "
        f"hours={hours}, seed_sboms={seed}, once={once})"
    )

    while not stop.is_set():
        if not seeded:
            try:
                _log(f"Seeding CycloneDX SBOMs from {seed_dir} into MongoDB...")
                results = seed_sboms(seed_dir, retries=seed_retries)
                _log(f"Seeded {len(results)} SBOM(s) into MongoDB.")
                seeded = True
            except Exception as err:
                _log(f"SBOM seeding failed (will retry next cycle): {err}")

        run_number += 1
        _log(f"Starting scheduled pipeline run #{run_number}...")
        try:
            result = run_pipeline(
                hours=hours,
                skip_incomplete=skip_incomplete,
                skip_low=skip_low,
                use_cache=use_cache,
                out_dir=out_dir,
                skip_if_unchanged=True,
                skip_empty_if_reports_exist=True,
            )
            severity = result.report.get("overall_severity_level", "?")
            findings = len(result.report.get("findings") or [])
            _log(
                f"Scheduled pipeline run #{run_number} completed "
                f"(overall_severity={severity}/4, findings={findings})."
            )
        except Exception as err:
            _log(f"Scheduled pipeline run #{run_number} failed: {err}")

        if once or stop.is_set():
            break

        _log(f"Waiting {interval_seconds}s until next scheduled run (polling manual triggers every {effective_poll}s)...")
        deadline = time.monotonic() + interval_seconds
        while not stop.is_set():
            try:
                job = claim_next_pipeline_run()
            except Exception as err:
                _log(f"Manual trigger poll error: {err}")
                job = None

            if job is not None:
                _execute_manual_job(job, out_dir=out_dir)
                deadline = time.monotonic() + interval_seconds
                _log(f"Waiting {interval_seconds}s until next scheduled run...")
                continue

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            stop.wait(timeout=min(effective_poll, remaining))

    _log("Backend scheduler stopped cleanly.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    default_seed_dir = Path(os.environ.get("SEED_SBOMS_DIR") or str(DEFAULT_SBOM_DIR))
    default_out_dir = Path(os.environ.get("PIPELINE_OUT_DIR") or "/data/output")

    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=_env_int("PIPELINE_INTERVAL_SECONDS", DEFAULT_INTERVAL_SECONDS),
        help="Seconds between scheduled pipeline runs (default: PIPELINE_INTERVAL_SECONDS env var or 600)",
    )
    parser.add_argument(
        "--poll-interval",
        type=int,
        default=_env_int("PIPELINE_POLL_SECONDS", DEFAULT_POLL_SECONDS),
        help="Seconds between checking MongoDB for manual UI triggers (default: 3)",
    )
    parser.add_argument(
        "--no-seed",
        action="store_true",
        default=not _env_bool("SEED_SBOMS", True),
        help="Skip initial SBOM seeding into MongoDB (default: SEED_SBOMS env var or enabled)",
    )
    parser.add_argument(
        "--seed-dir",
        type=Path,
        default=default_seed_dir,
        help=f"Directory of *.cdx.json files to seed on startup (default: {default_seed_dir})",
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=_env_int("PIPELINE_HOURS", 24),
        help="CVE look-back window in hours (default: PIPELINE_HOURS env var or 24)",
    )
    parser.add_argument(
        "--skip-incomplete",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("PIPELINE_SKIP_INCOMPLETE", True),
        help="Drop incomplete CVE advisories (default: PIPELINE_SKIP_INCOMPLETE env var or true)",
    )
    parser.add_argument(
        "--skip-low",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("PIPELINE_SKIP_LOW", False),
        help="Drop LOW overall risk advisories (default: PIPELINE_SKIP_LOW env var or false)",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        default=not _env_bool("PIPELINE_USE_CACHE", True),
        help="Disable incremental CVE source caching for scheduled runs",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=default_out_dir,
        help=f"Directory for pipeline JSON artifacts (default: {default_out_dir})",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single cycle and exit instead of looping",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    stop_event = threading.Event()

    def _handle_signal(signum, _frame):
        _log(f"Received signal {signum}, shutting down...")
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        return run_scheduler(
            interval_seconds=args.interval,
            poll_seconds=args.poll_interval,
            seed=not args.no_seed,
            seed_dir=args.seed_dir,
            hours=args.hours,
            skip_incomplete=args.skip_incomplete,
            skip_low=args.skip_low,
            use_cache=not args.no_cache,
            out_dir=args.out_dir,
            once=args.once,
            stop_event=stop_event,
        )
    except ValueError as err:
        _log(f"Configuration error: {err}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
