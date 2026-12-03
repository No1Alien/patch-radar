#!/usr/bin/env python3
"""Shared MongoDB storage layer for Patch Radar (pipeline and Streamlit frontend).

Provides a single source of truth for reading/writing CycloneDX SBOMs and
generated vulnerability remediation reports in MongoDB.

Environment variables:
    MONGO_URI (or MONGODB_URI): MongoDB connection URI (default: mongodb://localhost:27017)
    MONGO_DB (or MONGODB_DB): Database name (default: patch_radar)
    MONGO_SBOM_COLLECTION: Collection for CycloneDX SBOMs (default: sboms)
    MONGO_REPORT_COLLECTION: Collection for generated security reports (default: security_reports)
"""

from copy import deepcopy
from datetime import datetime, timezone
import json
import os
import re
import time
from typing import Any, Optional


DEFAULT_MONGO_URI = "mongodb://localhost:27017"
DEFAULT_MONGO_DB = "patch_radar"
DEFAULT_SBOM_COLLECTION = "sboms"
DEFAULT_REPORT_COLLECTION = "security_reports"
DEFAULT_RUNS_COLLECTION = "pipeline_runs"
DEFAULT_MONGO_TIMEOUT = 30

SAFE_SBOM_PART = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def resolve_mongo_uri(mongo_uri: Optional[str] = None) -> str:
    """Resolve MongoDB connection URI from explicit argument or environment."""
    return (
        mongo_uri
        or os.environ.get("MONGO_URI")
        or os.environ.get("MONGODB_URI")
        or DEFAULT_MONGO_URI
    ).strip()


def resolve_mongo_db(db_name: Optional[str] = None) -> str:
    """Resolve MongoDB database name from explicit argument or environment."""
    return (
        db_name
        or os.environ.get("MONGO_DB")
        or os.environ.get("MONGODB_DB")
        or DEFAULT_MONGO_DB
    ).strip()


def resolve_sbom_collection(collection_name: Optional[str] = None) -> str:
    """Resolve MongoDB SBOM collection name from explicit argument or environment."""
    return (
        collection_name
        or os.environ.get("MONGO_SBOM_COLLECTION")
        or DEFAULT_SBOM_COLLECTION
    ).strip()


def resolve_report_collection(collection_name: Optional[str] = None) -> str:
    """Resolve MongoDB security report collection name from explicit argument or environment."""
    return (
        collection_name
        or os.environ.get("MONGO_REPORT_COLLECTION")
        or DEFAULT_REPORT_COLLECTION
    ).strip()


def resolve_runs_collection(collection_name: Optional[str] = None) -> str:
    """Resolve MongoDB pipeline run queue collection name."""
    return (
        collection_name
        or os.environ.get("MONGO_RUNS_COLLECTION")
        or DEFAULT_RUNS_COLLECTION
    ).strip()


def _import_pymongo():
    try:
        import pymongo
        from pymongo import errors as pymongo_errors
        return pymongo, pymongo_errors
    except ImportError as err:
        raise RuntimeError(
            "pymongo is required for MongoDB access. Install it with: pip install -r requirements.txt"
        ) from err


def _get_pymongo_errors():
    try:
        from pymongo import errors as pymongo_errors
        return pymongo_errors
    except ImportError:
        return None


def create_mongo_client(mongo_uri: Optional[str] = None, timeout: int = DEFAULT_MONGO_TIMEOUT):
    """Create a configured PyMongo client using timeout in seconds."""
    pymongo, _ = _import_pymongo()
    uri = resolve_mongo_uri(mongo_uri)
    timeout_ms = max(1, int(timeout)) * 1000
    return pymongo.MongoClient(
        uri,
        serverSelectionTimeoutMS=timeout_ms,
        connectTimeoutMS=timeout_ms,
        socketTimeoutMS=timeout_ms,
    )


def _strip_mongo_id(doc: dict) -> dict:
    """Return a shallow copy of `doc` without MongoDB's `_id` field."""
    return {k: v for k, v in doc.items() if k != "_id"}


def _format_timestamp(value: Any) -> Optional[str]:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    if isinstance(value, str) and value.strip():
        return value
    return None


def validate_cyclonedx_sbom(sbom: Any) -> tuple[str, str]:
    """Validate a CycloneDX SBOM dict and return `(name, version)`."""
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("Not a valid CycloneDX SBOM (expected bomFormat == 'CycloneDX').")
    metadata = sbom.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(component, dict):
        raise ValueError("CycloneDX SBOM is missing metadata.component.")
    values = {}
    for field in ("name", "version"):
        val = component.get(field)
        if not isinstance(val, str) or not SAFE_SBOM_PART.match(val) or val in (".", ".."):
            raise ValueError(f"metadata.component.{field} is missing or contains invalid characters.")
        values[field] = val
    return values["name"], values["version"]


def normalize_sbom_document(doc: Any) -> Optional[dict]:
    """Normalize a MongoDB document into `{name, version, last_modified, sbom}`.

    Accepts both:
    - Wrapped documents: `{"name": ..., "version": ..., "sbom": {"bomFormat": "CycloneDX", ...}}`
    - Raw CycloneDX SBOM documents: `{"bomFormat": "CycloneDX", "metadata": {"component": {...}}, ...}`
    """
    if not isinstance(doc, dict):
        return None

    doc_id = str(doc["_id"]) if "_id" in doc and doc["_id"] is not None else None

    if isinstance(doc.get("sbom"), dict):
        sbom = _strip_mongo_id(doc["sbom"])
        meta = sbom.get("metadata") if isinstance(sbom.get("metadata"), dict) else {}
        component = meta.get("component") if isinstance(meta.get("component"), dict) else {}
        entry: dict[str, Any] = {
            "name": doc.get("name") or component.get("name"),
            "version": doc.get("version") or component.get("version"),
            "sbom": sbom,
        }
        if doc_id is not None:
            entry["id"] = doc_id
        if doc.get("key"):
            entry["key"] = doc["key"]
        last_modified = _format_timestamp(doc.get("last_modified") or doc.get("updated_at") or doc.get("created_at"))
        if last_modified:
            entry["last_modified"] = last_modified
        return entry

    if doc.get("bomFormat") == "CycloneDX":
        sbom = _strip_mongo_id(doc)
        meta = sbom.get("metadata") if isinstance(sbom.get("metadata"), dict) else {}
        component = meta.get("component") if isinstance(meta.get("component"), dict) else {}
        entry = {
            "name": component.get("name"),
            "version": component.get("version"),
            "sbom": sbom,
        }
        if doc_id is not None:
            entry["id"] = doc_id
        last_modified = _format_timestamp(meta.get("timestamp"))
        if last_modified:
            entry["last_modified"] = last_modified
        return entry

    return None


def normalize_report_document(doc: Any) -> Optional[dict]:
    """Normalize a MongoDB security report document into the UI/API shape."""
    if not isinstance(doc, dict):
        return None

    doc_id = str(doc["_id"]) if "_id" in doc and doc["_id"] is not None else None
    report_body = doc.get("report")
    if isinstance(report_body, dict):
        entry: dict[str, Any] = {
            "name": doc.get("name") or doc.get("filename") or doc_id or "report",
            "filename": doc.get("filename"),
            "created_at": _format_timestamp(doc.get("created_at") or doc.get("last_modified")),
            "last_modified": _format_timestamp(doc.get("last_modified") or doc.get("created_at")),
            "overall_severity_level": doc.get("overall_severity_level") or report_body.get("overall_severity_level"),
            "findings_count": (
                doc.get("findings_count")
                if doc.get("findings_count") is not None
                else len(report_body.get("findings") or [])
            ),
            "size_bytes": doc.get("size_bytes"),
            "report": report_body,
        }
        if doc_id is not None:
            entry["id"] = doc_id
        return entry

    # Also support bare report documents stored without the wrapper envelope.
    if isinstance(doc.get("findings"), list) and "overall_severity_level" in doc:
        clean = _strip_mongo_id(doc)
        entry = {
            "name": doc_id or "report",
            "created_at": _format_timestamp(doc.get("created_at")),
            "last_modified": _format_timestamp(doc.get("last_modified") or doc.get("created_at")),
            "overall_severity_level": clean.get("overall_severity_level"),
            "findings_count": len(clean.get("findings") or []),
            "report": clean,
        }
        if doc_id is not None:
            entry["id"] = doc_id
        return entry

    return None


def _build_report_name(filename: Optional[str], now: datetime) -> str:
    stem = os.path.basename(filename or "").rsplit(".", 1)[0] if filename else ""
    stem = re.sub(r"[^A-Za-z0-9._-]", "-", stem).strip(".-")[:100] or "report"
    stamp = now.strftime("%Y%m%dT%H%M%S%fZ")
    return f"{stamp}_{stem}"


def _is_non_retryable_mongo_error(err: Exception) -> bool:
    pymongo_errors = _get_pymongo_errors()
    if pymongo_errors is not None:
        non_retryable_types = tuple(
            cls
            for cls in (
                getattr(pymongo_errors, "ConfigurationError", None),
                getattr(pymongo_errors, "InvalidURI", None),
                getattr(pymongo_errors, "OperationFailure", None),
            )
            if cls is not None
        )
        if non_retryable_types and isinstance(err, non_retryable_types):
            return True
    return isinstance(err, (ValueError, TypeError))


def fetch_sboms_from_mongo(
    *,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
    retries: int = 3,
) -> dict:
    """Fetch all CycloneDX SBOM documents from MongoDB with retry/backoff."""
    resolved_db = resolve_mongo_db(db_name)
    resolved_collection = resolve_sbom_collection(collection_name)
    source_desc = f"mongodb://{resolved_db}/{resolved_collection}"

    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        try:
            with create_mongo_client(mongo_uri=mongo_uri, timeout=timeout) as client:
                collection = client[resolved_db][resolved_collection]
                raw_docs = list(collection.find({}))
            sboms = []
            for doc in raw_docs:
                normalized = normalize_sbom_document(doc)
                if normalized is not None:
                    sboms.append(normalized)
            sboms.sort(key=lambda item: (str(item.get("name") or ""), str(item.get("version") or "")))
            return {"count": len(sboms), "sboms": sboms}
        except RuntimeError:
            raise
        except Exception as err:
            if _is_non_retryable_mongo_error(err):
                raise RuntimeError(f"MongoDB error reading from {source_desc}: {err}") from err
            last_err = err
        if attempt < retries - 1:
            time.sleep(2 * (attempt + 1))

    raise RuntimeError(f"Failed to read SBOMs from MongoDB ({source_desc}): {last_err}")


def upsert_sbom_to_mongo(
    sbom: dict,
    *,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
    retries: int = 3,
) -> dict:
    """Validate and upsert a CycloneDX SBOM into MongoDB keyed by `(name, version)`."""
    name, version = validate_cyclonedx_sbom(sbom)
    # Reject NaN/Infinity before storing
    json.dumps(sbom, ensure_ascii=False, allow_nan=False)

    resolved_db = resolve_mongo_db(db_name)
    resolved_collection = resolve_sbom_collection(collection_name)
    target_desc = f"mongodb://{resolved_db}/{resolved_collection}"

    now_iso = datetime.now(timezone.utc).isoformat()
    key = f"sboms/{name}/{version}.cdx.json"
    document = {
        "name": name,
        "version": version,
        "key": key,
        "last_modified": now_iso,
        "sbom": deepcopy(_strip_mongo_id(sbom)),
    }

    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        try:
            doc_to_store = deepcopy(document)
            with create_mongo_client(mongo_uri=mongo_uri, timeout=timeout) as client:
                collection = client[resolved_db][resolved_collection]
                collection.replace_one({"name": name, "version": version}, doc_to_store, upsert=True)
            return {
                "database": resolved_db,
                "collection": resolved_collection,
                "name": name,
                "version": version,
                "key": key,
                "last_modified": now_iso,
            }
        except RuntimeError:
            raise
        except Exception as err:
            if _is_non_retryable_mongo_error(err):
                raise RuntimeError(f"MongoDB error writing SBOM to {target_desc}: {err}") from err
            last_err = err
        if attempt < retries - 1:
            time.sleep(2 * (attempt + 1))

    raise RuntimeError(f"Failed to store SBOM in MongoDB ({target_desc}): {last_err}")


def save_report_to_mongo(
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
    """Insert a generated JSON security report into MongoDB without overwriting older reports.

    When `skip_empty_if_reports_exist=True`, an empty report (`findings == []`) is not inserted
    if the collection already contains at least one report (preventing incremental runs with no
    new CVEs from burying earlier reports with findings).
    When `skip_if_unchanged=True`, skips inserting if the latest stored report has identical
    `overall_severity_level` and `findings`.
    """
    if not isinstance(report, dict):
        raise ValueError("Security report must be a JSON object (dict).")

    resolved_db = resolve_mongo_db(db_name)
    resolved_collection = resolve_report_collection(collection_name)
    target_desc = f"mongodb://{resolved_db}/{resolved_collection}"

    # Validate strict JSON compatibility (reject NaN/Infinity) and compute payload size.
    json_bytes = (json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    report_name = _build_report_name(filename, now)
    findings = report.get("findings") or []

    document = {
        "name": report_name,
        "filename": filename,
        "created_at": now_iso,
        "last_modified": now_iso,
        "overall_severity_level": report.get("overall_severity_level"),
        "findings_count": len(findings),
        "size_bytes": len(json_bytes),
        "report": deepcopy(report),
    }

    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        try:
            doc_to_insert = deepcopy(document)
            with create_mongo_client(mongo_uri=mongo_uri, timeout=timeout) as client:
                collection = client[resolved_db][resolved_collection]
                if skip_empty_if_reports_exist or skip_if_unchanged:
                    existing_docs = list(collection.find({}))
                    existing_reports = [
                        norm for d in existing_docs if (norm := normalize_report_document(d)) is not None
                    ]
                    if existing_reports:
                        if skip_empty_if_reports_exist and not findings:
                            return {
                                "database": resolved_db,
                                "collection": resolved_collection,
                                "inserted_id": None,
                                "name": None,
                                "skipped": True,
                                "reason": "empty_report_with_existing_reports",
                            }
                        if skip_if_unchanged:
                            existing_reports.sort(
                                key=lambda r: (
                                    str(r.get("last_modified") or r.get("created_at") or ""),
                                    str(r.get("name") or ""),
                                ),
                                reverse=True,
                            )
                            latest_body = existing_reports[0].get("report") or {}
                            if (
                                latest_body.get("overall_severity_level") == report.get("overall_severity_level")
                                and (latest_body.get("findings") or []) == findings
                            ):
                                return {
                                    "database": resolved_db,
                                    "collection": resolved_collection,
                                    "inserted_id": None,
                                    "name": existing_reports[0].get("name"),
                                    "skipped": True,
                                    "reason": "unchanged_report",
                                }
                result = collection.insert_one(doc_to_insert)
            return {
                "database": resolved_db,
                "collection": resolved_collection,
                "inserted_id": str(result.inserted_id),
                "name": report_name,
                "created_at": now_iso,
                "size_bytes": len(json_bytes),
                "skipped": False,
            }
        except RuntimeError:
            raise
        except Exception as err:
            if _is_non_retryable_mongo_error(err):
                raise RuntimeError(f"MongoDB error saving report to {target_desc}: {err}") from err
            last_err = err
        if attempt < retries - 1:
            time.sleep(2 * (attempt + 1))

    raise RuntimeError(f"Failed to save report to MongoDB ({target_desc}): {last_err}")


def ensure_indexes(
    *,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    sbom_collection: Optional[str] = None,
    report_collection: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
    retries: int = 3,
) -> None:
    """Create recommended MongoDB indexes for SBOMs and security reports."""
    resolved_db = resolve_mongo_db(db_name)
    resolved_sbom = resolve_sbom_collection(sbom_collection)
    resolved_report = resolve_report_collection(report_collection)
    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        try:
            with create_mongo_client(mongo_uri=mongo_uri, timeout=timeout) as client:
                db = client[resolved_db]
                db[resolved_sbom].create_index([("name", 1), ("version", 1)], unique=True)
                db[resolved_report].create_index([("last_modified", -1)])
            return
        except RuntimeError:
            raise
        except Exception as err:
            if _is_non_retryable_mongo_error(err):
                raise RuntimeError(f"MongoDB error creating indexes in {resolved_db}: {err}") from err
            last_err = err
        if attempt < retries - 1:
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"Failed to create MongoDB indexes in {resolved_db}: {last_err}")


def fetch_reports_from_mongo(
    *,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
    retries: int = 3,
) -> dict:
    """Fetch all generated security reports from MongoDB, ordered newest first."""
    resolved_db = resolve_mongo_db(db_name)
    resolved_collection = resolve_report_collection(collection_name)
    source_desc = f"mongodb://{resolved_db}/{resolved_collection}"

    last_err: Optional[Exception] = None
    for attempt in range(max(1, retries)):
        try:
            with create_mongo_client(mongo_uri=mongo_uri, timeout=timeout) as client:
                collection = client[resolved_db][resolved_collection]
                raw_docs = list(collection.find({}))
            reports = []
            for doc in raw_docs:
                normalized = normalize_report_document(doc)
                if normalized is not None:
                    reports.append(normalized)
            reports.sort(
                key=lambda r: (str(r.get("last_modified") or r.get("created_at") or ""), str(r.get("name") or "")),
                reverse=True,
            )
            return {"count": len(reports), "reports": reports}
        except RuntimeError:
            raise
        except Exception as err:
            if _is_non_retryable_mongo_error(err):
                raise RuntimeError(f"MongoDB error reading reports from {source_desc}: {err}") from err
            last_err = err
        if attempt < retries - 1:
            time.sleep(2 * (attempt + 1))

    raise RuntimeError(f"Failed to read reports from MongoDB ({source_desc}): {last_err}")


def _serialize_run_doc(doc: Optional[dict]) -> Optional[dict]:
    if not isinstance(doc, dict):
        return None
    out = _strip_mongo_id(doc)
    if "_id" in doc and doc["_id"] is not None:
        out["id"] = str(doc["_id"])
    return out


def request_pipeline_run(
    *,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    hours: int = 24,
    use_cache: bool = False,
    skip_incomplete: bool = True,
    skip_low: bool = False,
    requested_by: str = "frontend",
    timeout: int = DEFAULT_MONGO_TIMEOUT,
) -> dict:
    """Queue a manual pipeline run in MongoDB (returns existing active job if already queued/running)."""
    resolved_db = resolve_mongo_db(db_name)
    resolved_col = resolve_runs_collection(collection_name)
    now_iso = datetime.now(timezone.utc).isoformat()
    with create_mongo_client(mongo_uri=mongo_uri, timeout=timeout) as client:
        col = client[resolved_db][resolved_col]
        active = col.find_one({"status": {"$in": ["queued", "running"]}})
        if active is not None:
            info = _serialize_run_doc(active) or {}
            info["already_active"] = True
            return info
        doc = {
            "status": "queued",
            "requested_by": requested_by,
            "requested_at": now_iso,
            "hours": max(1, int(hours)),
            "use_cache": bool(use_cache),
            "skip_incomplete": bool(skip_incomplete),
            "skip_low": bool(skip_low),
        }
        result = col.insert_one(deepcopy(doc))
        doc["id"] = str(result.inserted_id)
        doc["already_active"] = False
        return doc


def claim_next_pipeline_run(
    *,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
) -> Optional[dict]:
    """Atomically claim the oldest queued manual pipeline run, returning it or None."""
    resolved_db = resolve_mongo_db(db_name)
    resolved_col = resolve_runs_collection(collection_name)
    now_iso = datetime.now(timezone.utc).isoformat()
    with create_mongo_client(mongo_uri=mongo_uri, timeout=timeout) as client:
        col = client[resolved_db][resolved_col]
        claimed = col.find_one_and_update(
            {"status": "queued"},
            {"$set": {"status": "running", "started_at": now_iso}},
            sort=[("requested_at", 1)],
        )
        if claimed is None:
            return None
        out = _serialize_run_doc(claimed)
        if out is not None:
            out["status"] = "running"
            out["started_at"] = now_iso
            out["_raw_id"] = claimed.get("_id")
        return out


def finish_pipeline_run(
    run_id: Any,
    *,
    status: str,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    summary: Optional[dict] = None,
    error: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
) -> None:
    """Mark a claimed pipeline run as `completed` or `failed` with result metadata."""
    resolved_db = resolve_mongo_db(db_name)
    resolved_col = resolve_runs_collection(collection_name)
    update_fields: dict[str, Any] = {
        "status": status,
        "finished_at": datetime.now(timezone.utc).isoformat(),
    }
    if summary:
        update_fields["summary"] = summary
    if error:
        update_fields["error"] = str(error)[:1000]
    with create_mongo_client(mongo_uri=mongo_uri, timeout=timeout) as client:
        col = client[resolved_db][resolved_col]
        col.update_one({"_id": run_id}, {"$set": update_fields})


def fetch_latest_pipeline_run(
    *,
    mongo_uri: Optional[str] = None,
    db_name: Optional[str] = None,
    collection_name: Optional[str] = None,
    timeout: int = DEFAULT_MONGO_TIMEOUT,
) -> Optional[dict]:
    """Fetch the most recent manual pipeline run status document from MongoDB."""
    resolved_db = resolve_mongo_db(db_name)
    resolved_col = resolve_runs_collection(collection_name)
    with create_mongo_client(mongo_uri=mongo_uri, timeout=timeout) as client:
        col = client[resolved_db][resolved_col]
        docs = list(col.find({}))
    if not docs:
        return None
    serialized = [s for d in docs if (s := _serialize_run_doc(d)) is not None]
    if not serialized:
        return None
    serialized.sort(
        key=lambda item: str(item.get("requested_at") or item.get("started_at") or item.get("finished_at") or ""),
        reverse=True,
    )
    return serialized[0]
