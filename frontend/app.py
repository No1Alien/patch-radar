"""Patch Radar Streamlit UI: Issues, Softwares, and Sources backed by MongoDB."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import threading
import time

import pandas as pd
import requests
import streamlit as st

_FRONTEND_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _FRONTEND_DIR.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))
if str(_FRONTEND_DIR) not in sys.path:
    sys.path.append(str(_FRONTEND_DIR))

from issues import load_reports, render_issues
from shared.mongo_store import (
    DEFAULT_MONGO_TIMEOUT,
    fetch_latest_pipeline_run,
    fetch_sboms_from_mongo,
    request_pipeline_run,
    resolve_mongo_db,
    resolve_mongo_uri,
    resolve_report_collection,
    resolve_runs_collection,
    resolve_sbom_collection,
    upsert_sbom_to_mongo,
)

MONGO_URI = resolve_mongo_uri()
MONGO_DB = resolve_mongo_db()
SBOM_COLLECTION = resolve_sbom_collection()
REPORT_COLLECTION = resolve_report_collection()
RUNS_COLLECTION = resolve_runs_collection()
MONGO_TIMEOUT = max(1, int(os.environ.get("MONGO_TIMEOUT", str(DEFAULT_MONGO_TIMEOUT))))
SBOM_TTL = 60  # seconds before a finished SBOM fetch is refreshed

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Catalogues of security issues (the sources the CVE watcher uses)
CATALOGUES = [
    {
        "Source": "CISA KEV",
        "Type": "Known exploited vulnerabilities",
        "Operator": "CISA (US)",
        "Link": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "Feed / API": KEV_URL,
    },
    {
        "Source": "NVD",
        "Type": "CVE database with CVSS and CPE data",
        "Operator": "NIST (US)",
        "Link": "https://nvd.nist.gov/",
        "Feed / API": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    },
    {
        "Source": "GitHub Advisories",
        "Type": "Open-source package advisories (GHSA)",
        "Operator": "GitHub",
        "Link": "https://github.com/advisories",
        "Feed / API": "https://api.github.com/advisories",
    },
    {
        "Source": "EUVD",
        "Type": "EU vulnerability database, exploited vulnerabilities",
        "Operator": "ENISA (EU)",
        "Link": "https://euvd.enisa.europa.eu/",
        "Feed / API": "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities",
    },
    {
        "Source": "CERT-Bund",
        "Type": "Security advisories (WID)",
        "Operator": "BSI (DE)",
        "Link": "https://wid.cert-bund.de/",
        "Feed / API": "https://wid.cert-bund.de/content/public/securityAdvisory",
    },
    {
        "Source": "CIRCL",
        "Type": "Vulnerability lookup (CVE 5 records)",
        "Operator": "CIRCL (LU)",
        "Link": "https://vulnerability.circl.lu/",
        "Feed / API": "https://vulnerability.circl.lu/api/vulnerability/last",
    },
]


def fetch_sboms(mongo_uri: str, db_name: str, collection_name: str, timeout: int):
    """Return (list of SBOM entries, fetch time) from MongoDB.
    Runs in a background thread, so it must not call Streamlit.
    """
    payload = fetch_sboms_from_mongo(
        mongo_uri=mongo_uri,
        db_name=db_name,
        collection_name=collection_name,
        timeout=timeout,
    )
    entries = payload.get("sboms", []) if isinstance(payload, dict) else payload
    return entries, datetime.now(timezone.utc)


@st.cache_resource
def sbom_loader():
    """Shared across sessions and reruns: one executor and the running/finished fetch per collection."""
    return {"executor": ThreadPoolExecutor(max_workers=2), "lock": threading.Lock(), "jobs": {}}


def sbom_future(mongo_uri: str, db_name: str, collection_name: str, timeout: int, refresh: bool = False):
    """Start the SBOM fetch in the background (unless a fresh or running one exists) and return its future."""
    loader = sbom_loader()
    job_key = (mongo_uri, db_name, collection_name)
    with loader["lock"]:
        job = loader["jobs"].get(job_key)
        stale = job and job["future"].done() and (
            time.time() - job["started"] > SBOM_TTL or job["future"].exception() is not None
        )
        if refresh or job is None or stale:
            job = {
                "future": loader["executor"].submit(fetch_sboms, mongo_uri, db_name, collection_name, timeout),
                "started": time.time(),
            }
            loader["jobs"][job_key] = job
        return job["future"]


@st.cache_data(ttl=3600, show_spinner="Loading CISA KEV catalogue ...")
def load_kev():
    """Return the CISA KEV catalogue as parsed JSON (about 2 MB)."""
    response = requests.get(KEV_URL, timeout=60)
    response.raise_for_status()
    return response.json(), datetime.now(timezone.utc)


def org_name(entity):
    return entity.get("name") if isinstance(entity, dict) else None


def license_text(component):
    names = []
    for item in component.get("licenses") or []:
        lic = item.get("license") or {}
        names.append(lic.get("id") or lic.get("name") or item.get("expression") or "?")
    return ", ".join(names)


def ecosystem(component):
    purl = component.get("purl") or ""
    return purl.split("/")[0].replace("pkg:", "") if purl.startswith("pkg:") else None


def application_row(entry):
    sbom = entry.get("sbom") or {}
    meta = sbom.get("metadata") or {}
    app = meta.get("component") or {}
    components = sbom.get("components") or []
    return {
        "Application": entry.get("name") or app.get("name"),
        "Version": entry.get("version") or app.get("version"),
        "Supplier": org_name(app.get("supplier")) or org_name(meta.get("supplier")),
        "Author": app.get("author"),
        "Components": len(components),
        "Ecosystems": ", ".join(sorted({e for e in map(ecosystem, components) if e})),
        "Licenses": len({license_text(c) for c in components if license_text(c)}),
        "SBOM created": meta.get("timestamp"),
        "Updated": entry.get("last_modified"),
        "Spec": f"{sbom.get('bomFormat', '')} {sbom.get('specVersion', '')}".strip(),
    }


def component_rows(entry):
    rows = []
    for c in (entry.get("sbom") or {}).get("components", []):
        rows.append(
            {
                "Name": c.get("name"),
                "Version": c.get("version"),
                "Ecosystem": ecosystem(c),
                "Group": c.get("group"),
                "Supplier": org_name(c.get("supplier")),
                "Author": c.get("author"),
                "License": license_text(c),
                "Has CPE": bool(c.get("cpe")),
                "PURL": c.get("purl"),
            }
        )
    return rows


def trigger_pipeline_run(
    mongo_uri: str,
    db_name: str,
    runs_collection: str,
    timeout: int,
    *,
    hours: int = 24,
    full_scan: bool = True,
) -> dict:
    """Queue a manual pipeline run in MongoDB for the isolated backend container."""
    return request_pipeline_run(
        mongo_uri=mongo_uri,
        db_name=db_name,
        collection_name=runs_collection,
        hours=hours,
        use_cache=not full_scan,
        skip_incomplete=True,
        requested_by="frontend",
        timeout=timeout,
    )


def render_pipeline_controls(mongo_uri: str, db_name: str, runs_collection: str, timeout: int) -> None:
    """Render the Run Pipeline button and latest manual trigger status bar."""
    latest_run = None
    run_err = None
    try:
        latest_run = fetch_latest_pipeline_run(
            mongo_uri=mongo_uri,
            db_name=db_name,
            collection_name=runs_collection,
            timeout=timeout,
        )
    except (RuntimeError, ValueError, OSError) as exc:
        run_err = str(exc)

    status = (latest_run or {}).get("status")
    is_busy = status in ("queued", "running")

    # Auto-invalidate cached reports once a previously seen manual run finishes.
    if latest_run and status == "completed":
        last_completed_id = latest_run.get("id")
        if last_completed_id and st.session_state.get("last_completed_run_id") != last_completed_id:
            st.session_state["last_completed_run_id"] = last_completed_id
            load_reports.clear()

    col_btn, col_opt, col_status = st.columns([1.4, 1.8, 3.8], vertical_alignment="center")
    full_scan = col_opt.checkbox(
        "Full 24h rescan (ignore cache)",
        value=True,
        key="trigger_full_scan",
        help="Recommended after uploading a new SBOM so all CVEs in the 24h window are matched.",
    )
    if col_btn.button(
        "▶ Run pipeline now",
        type="primary",
        disabled=is_busy,
        key="run_pipeline_now_btn",
        width="stretch",
    ):
        try:
            job = trigger_pipeline_run(
                mongo_uri,
                db_name,
                runs_collection,
                timeout,
                hours=24,
                full_scan=full_scan,
            )
            if job.get("already_active"):
                st.toast("A pipeline run is already in progress.")
            else:
                st.toast("Pipeline run queued — backend will pick it up within seconds.")
            st.rerun()
        except (RuntimeError, ValueError, OSError) as exc:
            st.error(f"Could not queue pipeline run: {exc}")

    with col_status:
        if run_err:
            st.caption(f"Pipeline status unavailable: {run_err}")
        elif status == "queued":
            s_left, s_right = st.columns([3, 1], vertical_alignment="center")
            s_left.info(f"Queued at `{(latest_run.get('requested_at') or '')[:19]}Z` — waiting for backend...")
            if s_right.button("Refresh", key="refresh_run_status"):
                load_reports.clear()
                st.rerun()
        elif status == "running":
            s_left, s_right = st.columns([3, 1], vertical_alignment="center")
            s_left.info(f"Pipeline running (started `{(latest_run.get('started_at') or '')[:19]}Z`)...")
            if s_right.button("Refresh", key="refresh_run_status"):
                load_reports.clear()
                st.rerun()
        elif status == "completed":
            summary = latest_run.get("summary") or {}
            finished = (latest_run.get("finished_at") or "")[:19]
            st.success(
                f"Last manual run completed (`{finished}Z`): "
                f"{summary.get('cves', '?')} CVEs, {summary.get('matches', '?')} matches, "
                f"{summary.get('findings', '?')} findings."
            )
        elif status == "failed":
            finished = (latest_run.get("finished_at") or "")[:19]
            st.error(f"Last manual run failed (`{finished}Z`): {latest_run.get('error') or 'unknown error'}")


def main():
    st.set_page_config(page_title="Patch Radar for P(r)omelo Bank", layout="wide")
    st.markdown(
        """<style>
        header[data-testid="stHeader"],
        [data-testid="stToolbar"],
        [data-testid="stDecoration"] {
            display: none;
        }
        [data-testid="stMainBlockContainer"] {
            padding-top: 2rem;
        }
        </style>""",
        unsafe_allow_html=True,
    )

    st.title("Patch Radar for P(r)omelo Bank")
    render_pipeline_controls(MONGO_URI, MONGO_DB, RUNS_COLLECTION, MONGO_TIMEOUT)
    tab_issues, tab_software, tab_sources = st.tabs(["Issues", "Softwares", "Sources"])

    # 1. Security report first (blocking, it is the landing tab)
    with tab_issues:
        st.subheader("Issues")
        render_issues(MONGO_URI, MONGO_DB, REPORT_COLLECTION, MONGO_TIMEOUT)

    # 2. Then start the SBOM fetch in the background; the Sources tab renders meanwhile
    sboms = sbom_future(MONGO_URI, MONGO_DB, SBOM_COLLECTION, MONGO_TIMEOUT)

    with tab_sources:
        st.subheader("Sources")
        st.caption("Catalogues of security issues")
        st.dataframe(
            pd.DataFrame(CATALOGUES),
            width="stretch",
            hide_index=True,
            column_config={
                "Link": st.column_config.LinkColumn("Link"),
                "Feed / API": st.column_config.LinkColumn("Feed / API"),
            },
        )

        st.markdown("#### CISA Known Exploited Vulnerabilities")
        try:
            kev, kev_fetched = load_kev()
        except (requests.RequestException, ValueError) as exc:
            st.error(f"Could not load the CISA KEV catalogue: {exc}")
        else:
            vulns = kev.get("vulnerabilities", [])
            c1, c2, c3 = st.columns(3)
            c1.metric("Entries", kev.get("count", len(vulns)))
            c2.metric("Catalogue version", kev.get("catalogVersion", "-"))
            c3.metric("Released", (kev.get("dateReleased") or "-")[:10])
            kev_query = st.text_input("Filter KEV (CVE, vendor, product, name)")
            frame = pd.DataFrame(
                [
                    {
                        "CVE": v.get("cveID"),
                        "Vendor": v.get("vendorProject"),
                        "Product": v.get("product"),
                        "Name": v.get("vulnerabilityName"),
                        "Added": v.get("dateAdded"),
                        "Due": v.get("dueDate"),
                        "Ransomware": v.get("knownRansomwareCampaignUse"),
                        "Details": f"https://nvd.nist.gov/vuln/detail/{v.get('cveID')}",
                    }
                    for v in vulns
                ]
            ).sort_values(["Added", "CVE"], ascending=False)
            if kev_query:
                frame = frame[
                    frame.drop(columns=["Details"])
                    .astype(str)
                    .apply(lambda col: col.str.contains(kev_query, case=False, regex=False))
                    .any(axis=1)
                ]
            st.caption(
                f"{len(frame)} entries, newest first. Fetched "
                f"{kev_fetched.strftime('%Y-%m-%d %H:%M:%S')} UTC."
            )
            st.dataframe(
                frame.head(200),
                width="stretch",
                hide_index=True,
                column_config={"Details": st.column_config.LinkColumn("Details", display_text="NVD")},
            )

    # 3. SBOMs last: wait for the background fetch only after everything else is on screen
    with tab_software:
        st.subheader("Softwares")
        with st.expander("Upload CycloneDX SBOM to MongoDB", expanded=False):
            uploaded = st.file_uploader("CycloneDX JSON file", type=["json"], key="sbom_uploader")
            if uploaded is not None and st.button("Save SBOM", key="save_sbom_btn"):
                try:
                    sbom_doc = json.loads(uploaded.getvalue().decode("utf-8-sig"))
                    saved = upsert_sbom_to_mongo(
                        sbom_doc,
                        mongo_uri=MONGO_URI,
                        db_name=MONGO_DB,
                        collection_name=SBOM_COLLECTION,
                        timeout=MONGO_TIMEOUT,
                    )
                    st.success(
                        f"Saved `{saved['name']}@{saved['version']}` to `{saved['database']}.{saved['collection']}`."
                    )
                    sbom_future(MONGO_URI, MONGO_DB, SBOM_COLLECTION, MONGO_TIMEOUT, refresh=True)
                    st.rerun()
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RuntimeError) as exc:
                    st.error(f"Could not save SBOM: {exc}")

        error, entries, fetched_at = None, [], None
        with st.spinner("Loading SBOMs from MongoDB ..."):
            try:
                entries, fetched_at = sboms.result()
            except (RuntimeError, ValueError, OSError) as exc:
                error = str(exc)
        if error:
            st.error(f"Could not load SBOMs from MongoDB (`{MONGO_DB}.{SBOM_COLLECTION}`): {error}")
        elif not entries:
            st.warning(
                f"No SBOMs found in MongoDB (`{MONGO_DB}.{SBOM_COLLECTION}`). "
                "Seed the bundled SBOMs with `python3 pipeline/seed_sboms.py` or upload one above."
            )
        else:
            left, right = st.columns([5, 1])
            left.caption(
                f"{len(entries)} SBOMs from MongoDB (`{MONGO_DB}.{SBOM_COLLECTION}`), fetched "
                f"{fetched_at.strftime('%Y-%m-%d %H:%M:%S')} UTC"
            )
            if right.button("Reload data"):
                sbom_future(MONGO_URI, MONGO_DB, SBOM_COLLECTION, MONGO_TIMEOUT, refresh=True)
                st.rerun()
            apps = pd.DataFrame([application_row(e) for e in entries])
            st.dataframe(apps, width="stretch", hide_index=True)

            labels = [f"{e.get('name')} {e.get('version')}" for e in entries]
            chosen = st.selectbox("Show components of", labels)
            comps = pd.DataFrame(component_rows(entries[labels.index(chosen)]))
            query = st.text_input("Filter components (name, group, supplier, license)")
            if query and not comps.empty:
                mask = (
                    comps.drop(columns=["Has CPE"])
                    .astype(str)
                    .apply(lambda col: col.str.contains(query, case=False, regex=False))
                    .any(axis=1)
                )
                comps = comps[mask]
            st.caption(f"{len(comps)} components")
            st.dataframe(comps, width="stretch", hide_index=True)


if __name__ == "__main__":
    main()
