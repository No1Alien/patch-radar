"""Issues tab: security findings loaded directly from MongoDB (`security_reports` collection).
Findings sharing the same CVE are merged into a single card listing all affected
applications/products. `likely_not_affected` entries are hidden by default.
"""

from datetime import date, datetime, timezone
from pathlib import Path
import re
import sys

import streamlit as st

_FRONTEND_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _FRONTEND_DIR.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from shared.mongo_store import fetch_reports_from_mongo

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
SEVERITY_COLOR = {"Critical": "red", "High": "orange", "Medium": "yellow", "Low": "blue"}
SEVERITY_BY_LEVEL = {v: k for k, v in SEVERITY_ORDER.items()}
ASSESSMENT_PRIORITY = {"likely_affected": 3, "needs_verification": 2, "likely_not_affected": 1}
_ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")


@st.cache_data(ttl=60, show_spinner="Loading security reports from MongoDB ...")
def load_reports(mongo_uri: str, db_name: str, collection_name: str, timeout: int):
    """Return (list of report entries newest-first, fetch time)."""
    payload = fetch_reports_from_mongo(
        mongo_uri=mongo_uri,
        db_name=db_name,
        collection_name=collection_name,
        timeout=timeout,
    )
    reports = payload.get("reports", []) if isinstance(payload, dict) else payload
    return reports, datetime.now(timezone.utc)


def severity_label(finding: dict) -> str:
    return finding.get("severity_label") or SEVERITY_BY_LEVEL.get(finding.get("severity_level"), "Unknown")


def _parse_deadline_date(deadline) -> date | None:
    if not isinstance(deadline, str) or not deadline.strip():
        return None
    match = _ISO_DATE_RE.search(deadline)
    if not match:
        return None
    try:
        return date.fromisoformat(match.group(1))
    except ValueError:
        return None


def _dedup_preserve_order(items) -> list[str]:
    seen = set()
    out = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _finding_priority(f: dict) -> tuple:
    sev = SEVERITY_ORDER.get(severity_label(f), 0)
    assess = ASSESSMENT_PRIORITY.get(f.get("version_assessment") or "", 0)
    deadline_dt = _parse_deadline_date(f.get("patch_deadline"))
    return (sev, assess, -(deadline_dt.toordinal()) if deadline_dt else -9999999)


def count_not_affected_findings(report: dict) -> int:
    """Count raw findings in `report` marked `likely_not_affected`."""
    return sum(
        (f.get("version_assessment") == "likely_not_affected")
        for f in ((report.get("report") or {}).get("findings") or [])
    )


def prepared(report: dict, *, include_not_affected: bool = True) -> list[dict]:
    """Merge findings by `cve_id` into one card per CVE listing all affected products."""
    raw_findings = (report.get("report") or {}).get("findings") or []
    grouped_by_cve: dict[tuple, list[dict]] = {}
    for idx, f in enumerate(raw_findings):
        if not include_not_affected and f.get("version_assessment") == "likely_not_affected":
            continue
        cve_id = (f.get("cve_id") or "").strip()
        key = ("cve", cve_id) if cve_id else ("row", idx)
        grouped_by_cve.setdefault(key, []).append(f)

    rows = []
    for key, members in grouped_by_cve.items():
        best = max(members, key=_finding_priority)
        row = dict(best)

        # Collapse sibling components per application within this CVE
        by_app: dict[str, list[dict]] = {}
        for m in members:
            app_name = (m.get("application") or "-").strip() or "-"
            by_app.setdefault(app_name, []).append(m)

        affected_products = []
        for app_name in sorted(by_app, key=str.lower):
            app_members = by_app[app_name]
            app_best = max(app_members, key=_finding_priority)
            app_comps = _dedup_preserve_order(m.get("component") for m in app_members)
            app_versions = _dedup_preserve_order(m.get("installed_version") for m in app_members)
            affected_products.append(
                {
                    "application": app_name,
                    "components": app_comps,
                    "versions": app_versions,
                    "business_process": app_best.get("business_process"),
                    "version_assessment": app_best.get("version_assessment"),
                }
            )

        app_names = [p["application"] for p in affected_products if p["application"] != "-"]
        comp_names = _dedup_preserve_order(c for p in affected_products for c in p["components"])
        versions = _dedup_preserve_order(v for p in affected_products for v in p["versions"])
        processes = _dedup_preserve_order(p.get("business_process") for p in affected_products)
        assessments = _dedup_preserve_order(p.get("version_assessment") for p in affected_products)
        mitigations = _dedup_preserve_order(
            mit for m in members for mit in (m.get("mitigations") or [])
        )

        row["affected_products"] = affected_products
        row["affected_count"] = len(affected_products)
        row["applications"] = app_names
        row["application"] = ", ".join(app_names) if app_names else best.get("application")
        row["components"] = comp_names
        row["component"] = ", ".join(comp_names) if comp_names else best.get("component")
        row["business_processes"] = processes
        row["business_process"] = ", ".join(processes) if processes else best.get("business_process")
        row["version_assessments"] = assessments
        row["installed_version"] = ", ".join(versions) if versions else best.get("installed_version")
        if mitigations:
            row["mitigations"] = mitigations

        row["_id"] = key[1] if key[0] == "cve" else f"row:{key[1]}"
        row["severity"] = severity_label(row)
        row["rank"] = SEVERITY_ORDER.get(row["severity"], 0)
        deadline_dt = _parse_deadline_date(row.get("patch_deadline"))
        row["overdue"] = bool(deadline_dt and deadline_dt < date.today())
        rows.append(row)
    return rows


def default_report_index(reports: list[dict]) -> int:
    """Prefer the newest report that actually contains findings; fallback to index 0."""
    for idx, entry in enumerate(reports):
        findings = (entry.get("report") or {}).get("findings") or []
        if findings:
            return idx
    return 0


SORTS = {
    "Severity": lambda r: (r["rank"], r.get("affected_count", 0), r.get("cve_id") or ""),
    "Patch deadline": lambda r: (
        (_parse_deadline_date(r.get("patch_deadline")).isoformat())
        if _parse_deadline_date(r.get("patch_deadline"))
        else "9999-12-31"
    ),
    "Affected products": lambda r: (r.get("affected_count", 0), r["rank"]),
    "CVE": lambda r: r.get("cve_id") or "",
    "Component": lambda r: (r.get("component") or "").lower(),
}


def filter_and_sort(
    rows,
    query="",
    severities=(),
    applications=(),
    components=(),
    processes=(),
    assessments=(),
    include_not_affected=True,
    sort_by="Severity",
    ascending=False,
):
    q = query.strip().lower()
    app_set = set(applications)
    comp_set = set(components)
    proc_set = set(processes)
    assess_set = set(assessments)
    out = []
    for r in rows:
        if not include_not_affected and r.get("version_assessment") == "likely_not_affected":
            continue
        if q and q not in " ".join(
            str(r.get(k) or "")
            for k in (
                "cve_id",
                "application",
                "component",
                "business_process",
                "recommended_action",
                "risk_if_missed",
            )
        ).lower():
            continue
        if severities and r["severity"] not in severities:
            continue
        if app_set:
            row_apps = set(r.get("applications") or ([r["application"]] if r.get("application") else []))
            if not (row_apps & app_set):
                continue
        if comp_set:
            row_comps = set(r.get("components") or ([r["component"]] if r.get("component") else []))
            if not (row_comps & comp_set):
                continue
        if proc_set:
            row_procs = set(r.get("business_processes") or ([r["business_process"]] if r.get("business_process") else []))
            if not (row_procs & proc_set):
                continue
        if assess_set:
            row_assess = set(
                r.get("version_assessments")
                or ([r["version_assessment"]] if r.get("version_assessment") else [])
            )
            if not (row_assess & assess_set):
                continue
        out.append(r)
    return sorted(out, key=SORTS[sort_by], reverse=not ascending)


def dismiss_issue(issue_id: str) -> None:
    st.session_state.setdefault("resolved_issues", set()).add(issue_id)


def _format_affected_products_md(products: list[dict]) -> str:
    lines = []
    for p in products:
        comps = ", ".join(p.get("components") or []) or "-"
        vers = ", ".join(p.get("versions") or [])
        comp_label = f"`{comps}` (`{vers}`)" if vers else f"`{comps}`"
        bp = f" · _{p['business_process']}_" if p.get("business_process") else ""
        tag = ""
        if p.get("version_assessment") == "likely_not_affected":
            tag = " *(likely not affected)*"
        lines.append(f"- **{p['application']}** — {comp_label}{bp}{tag}")
    return "\n".join(lines)


def render_card(r: dict) -> None:
    with st.container(border=True):
        head_left, head_right = st.columns([6, 1], vertical_alignment="center")
        affected_count = r.get("affected_count") or len(r.get("affected_products") or [])
        badges = [f":{SEVERITY_COLOR.get(r['severity'], 'gray')}-badge[{r['severity']}]"]
        badges.append(f":gray-badge[{affected_count} affected product{'s' if affected_count != 1 else ''}]")
        if r.get("version_assessment"):
            badges.append(f":violet-badge[{r['version_assessment'].replace('_', ' ')}]")
        if r["overdue"]:
            badges.append(":orange-badge[Patch deadline passed]")
        head_left.markdown(" ".join(badges))
        head_right.button(
            "Resolved",
            key=f"resolve_{r['_id']}",
            on_click=dismiss_issue,
            args=(r["_id"],),
            width="stretch",
        )

        cve = r.get("cve_id") or "-"
        cve_link = f"[{cve}]({r['source_url']})" if r.get("source_url") else cve
        comp_title = r.get("component") or "-"
        st.markdown(f"#### {cve_link} — {comp_title}")
        if r.get("business_process"):
            st.caption(f"Business processes: {r['business_process']}")

        left, arrow, right = st.columns([6, 1, 5], vertical_alignment="center")
        products = r.get("affected_products") or []
        if products:
            left.error(f"**Affected products ({len(products)})**\n{_format_affected_products_md(products)}")
        else:
            left.error(
                f"**Affected software**  \n"
                f"Application: **{r.get('application') or '-'}**  \n"
                f"Component: **{r.get('component') or '-'} {r.get('installed_version') or ''}**"
            )
        arrow.markdown("<h2 style='text-align:center'>➜</h2>", unsafe_allow_html=True)
        mitigations = r.get("mitigations") or []
        if r.get("fixed_version"):
            right.success(
                f"**Software to patch**  \n"
                f"Upgrade **{comp_title}** to **{r['fixed_version']}**  \n"
                f"Then rebuild and redeploy the {affected_count} affected product"
                f"{'s' if affected_count != 1 else ''}."
            )
        elif mitigations:
            bullets = "\n".join(f"- {m}" for m in mitigations)
            right.warning(f"**Mitigations:**\n{bullets}")
        else:
            right.warning("**No fixed version available**  \nApply the containment measures below.")

        m1, m2, m3 = st.columns(3)
        m1.metric("Installed version(s)", r.get("installed_version") or "-")
        m2.metric("Fixed in", r.get("fixed_version") or "-")
        m3.metric("Patch deadline", r.get("patch_deadline") or "-")

        if r.get("version_assessment_reason"):
            st.markdown(f"**Version check**  \n{r['version_assessment_reason']}")
        if r.get("risk_if_missed"):
            st.markdown(f"**Risk if missed**  \n{r['risk_if_missed']}")
        if r.get("recommended_action"):
            st.info(f"**Recommended action:** {r['recommended_action']}")
        if r.get("fixed_version") and mitigations:
            with st.expander("Mitigations"):
                for m in mitigations:
                    st.markdown(f"- {m}")


def render_issues(mongo_uri: str, db_name: str, collection_name: str, timeout: int) -> None:
    try:
        reports, fetched_at = load_reports(mongo_uri, db_name, collection_name, timeout)
    except (RuntimeError, ValueError, OSError) as exc:
        st.error(f"Could not load security reports from MongoDB ({db_name}.{collection_name}): {exc}")
        return
    if not reports:
        st.info(
            f"No security reports found in MongoDB (`{db_name}.{collection_name}`). "
            "Run the pipeline (`python3 pipeline/pipeline.py`) to generate and store a report."
        )
        return

    left_hdr, right_hdr = st.columns([5, 1], vertical_alignment="center")
    if len(reports) > 1:
        labels = [
            f"{r.get('name')} — {len((r.get('report') or {}).get('findings') or [])} raw findings "
            f"({r.get('last_modified') or r.get('created_at') or '-'})"
            for r in reports
        ]
        chosen_idx = left_hdr.selectbox(
            "Security report",
            range(len(reports)),
            index=default_report_index(reports),
            format_func=lambda i: labels[i],
            label_visibility="collapsed",
        )
        selected = reports[chosen_idx]
    else:
        selected = reports[0]

    if right_hdr.button("Reload reports", key="reload_reports"):
        load_reports.clear()
        st.rerun()

    body = selected.get("report") or {}
    overall = SEVERITY_BY_LEVEL.get(body.get("overall_severity_level"), "Unknown")
    st.caption(
        f"Report `{selected.get('name')}` from `{db_name}.{collection_name}` · "
        f"created {selected.get('last_modified') or selected.get('created_at') or '-'} · "
        f"fetched {fetched_at.strftime('%Y-%m-%d %H:%M:%S')} UTC"
    )
    if body.get("executive_summary"):
        st.markdown(f":{SEVERITY_COLOR.get(overall, 'gray')}-badge[Overall: {overall}]")
        st.write(body["executive_summary"])

    hidden_not_affected = count_not_affected_findings(selected)
    show_not_affected = st.toggle(
        f"Include likely not affected products ({hidden_not_affected} entries)",
        value=False,
        key="iss_show_not_affected",
    )

    rows = prepared(selected, include_not_affected=show_not_affected)

    with st.expander("Filter and sort", expanded=False):
        a, b, c = st.columns([2, 1, 1])
        query = a.text_input("Search", placeholder="CVE, product, component, process, action", key="iss_q")
        sort_by = b.selectbox("Sort by", list(SORTS), key="iss_sort")
        ascending = c.toggle("Ascending", value=False, key="iss_asc")
        d, e, f = st.columns(3)
        severities = d.multiselect("Severity", list(SEVERITY_ORDER), key="iss_sev")
        all_apps = sorted({app for r in rows for app in (r.get("applications") or [])})
        applications = e.multiselect("Affected product", all_apps, key="iss_app")
        all_components = sorted({comp for r in rows for comp in (r.get("components") or [])})
        components = f.multiselect("Component", all_components, key="iss_comp")
        g, h = st.columns(2)
        all_processes = sorted({proc for r in rows for proc in (r.get("business_processes") or [])})
        processes = g.multiselect("Business process", all_processes, key="iss_proc")
        all_assessments = sorted({a_val for r in rows for a_val in (r.get("version_assessments") or [])})
        assessments = h.multiselect("Version assessment", all_assessments, key="iss_assess")

    resolved_ids = st.session_state.setdefault("resolved_issues", set())
    active_rows = [r for r in rows if r["_id"] not in resolved_ids]
    shown = filter_and_sort(
        active_rows,
        query,
        severities,
        applications,
        components,
        processes,
        assessments,
        include_not_affected=show_not_affected,
        sort_by=sort_by,
        ascending=ascending,
    )

    st.markdown(
        """<style>
        .st-key-critical_kpi [data-testid="stMetric"] {
            background-color: rgba(255, 75, 75, 0.14);
            border: 1px solid rgba(255, 75, 75, 0.5);
            border-radius: 0.5rem;
            padding: 0.5rem 0.75rem;
        }
        .st-key-critical_kpi [data-testid="stMetricLabel"],
        .st-key-critical_kpi [data-testid="stMetricLabel"] *,
        .st-key-critical_kpi [data-testid="stMetricValue"],
        .st-key-critical_kpi [data-testid="stMetricValue"] * {
            color: #ff4b4b;
        }
        </style>""",
        unsafe_allow_html=True,
    )
    k1, k2, k3, k4 = st.columns(4, vertical_alignment="center")
    k1.metric("Unique CVEs", f"{len(shown)} / {len(active_rows)}")
    with k2.container(key="critical_kpi"):
        st.metric("Critical CVEs", sum(r["severity"] == "Critical" for r in shown))
    k3.metric("Affected products", sum(r.get("affected_count", 0) for r in shown))
    k4.metric("Deadline passed", sum(r["overdue"] for r in shown))
    if not active_rows and (body.get("findings") or []):
        if hidden_not_affected and not show_not_affected:
            st.info(
                f"No affected CVEs to display ({hidden_not_affected} likely-not-affected entries are hidden)."
            )
        else:
            st.success("All CVEs have been marked as resolved.")
    elif not shown:
        st.info("No issues match the current filters.")
    for r in shown:
        render_card(r)
