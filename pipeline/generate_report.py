#!/usr/bin/env python3
"""Generate a JSON vulnerability remediation report from matches.json using the OpenAI API.

Reads `OPENAI_API_KEY` from the environment (plus optional `OPENAI_MODEL` and
`OPENAI_BASE_URL`), instructs the OpenAI Chat Completions API to output strict
JSON only, and saves the result to `output.json` by default.

Usage:
    export OPENAI_API_KEY="sk-..."
    python3 generate_report.py matches.json
    python3 generate_report.py matches.json custom_output.json
"""

import argparse
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
import time
from typing import Optional
import urllib.error
import urllib.request

from matcher import _reject_non_standard_json, load_json


DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_HTTP_TIMEOUT = 90
HTTP_USER_AGENT = "cve-report-generator/1.0 (+cve-matching)"

SEVERITY_LABELS = {
    4: "Critical",
    3: "High",
    2: "Medium",
    1: "Low",
}

REPORT_JSON_SCHEMA = {
    "name": "vulnerability_remediation_report",
    "strict": True,
    "schema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["overall_severity_level", "executive_summary", "findings"],
        "properties": {
            "overall_severity_level": {
                "type": "integer",
                "enum": [1, 2, 3, 4],
                "description": "Highest severity level across all findings (4 = Critical, 3 = High, 2 = Medium, 1 = Low).",
            },
            "executive_summary": {
                "type": "string",
                "description": "Concise 2-4 sentence management summary of exposure, urgency, and immediate priorities.",
            },
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "severity_level",
                        "severity_label",
                        "cve_id",
                        "application",
                        "component",
                        "installed_version",
                        "business_process",
                        "version_assessment",
                        "version_assessment_reason",
                        "fixed_version",
                        "recommended_action",
                        "mitigations",
                        "patch_deadline",
                        "risk_if_missed",
                        "source_url",
                    ],
                    "properties": {
                        "severity_level": {
                            "type": "integer",
                            "enum": [1, 2, 3, 4],
                        },
                        "severity_label": {
                            "type": "string",
                            "enum": ["Critical", "High", "Medium", "Low"],
                        },
                        "cve_id": {"type": "string"},
                        "application": {"type": "string"},
                        "component": {"type": "string"},
                        "installed_version": {"type": ["string", "null"]},
                        "business_process": {"type": ["string", "null"]},
                        "version_assessment": {
                            "type": "string",
                            "enum": ["likely_affected", "likely_not_affected", "needs_verification"],
                        },
                        "version_assessment_reason": {"type": "string"},
                        "fixed_version": {
                            "type": ["string", "null"],
                            "description": "Exact fixed version/range supported by the advisory data, or null if none is known.",
                        },
                        "recommended_action": {
                            "type": "string",
                            "description": "Clear actionable remediation guidance (upgrade steps if fixed version exists, otherwise verification + mitigation steps).",
                        },
                        "mitigations": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Concrete technical/operational mitigations (required especially when no fixed version is available, or as interim controls before patching).",
                        },
                        "patch_deadline": {
                            "type": "string",
                            "description": "Concrete remediation deadline including timeframe and calendar date (YYYY-MM-DD).",
                        },
                        "risk_if_missed": {
                            "type": "string",
                            "description": "Concrete technical and business impact if the deadline is missed.",
                        },
                        "source_url": {"type": ["string", "null"]},
                    },
                },
            },
        },
    },
}

SYSTEM_PROMPT = """You are a senior Application Security and Vulnerability Management analyst producing an actionable remediation report for an enterprise IT and security operations team.

You will receive JSON output from an automated SBOM-to-CVE matcher (`matches.json`) plus the current UTC date.
Every match in the input has `version_status: "not_checked"`, meaning the matcher matched vendor/product/package identity only and has NOT formally verified version ranges yet.

Follow these strict rules:
1. **Severity Level (1 to 4, where 4 is Critical)**:
   - **4 (Critical)**: Actively exploited (`in_kev: true` or `euvd_exploited: true`), OR CVSS >= 9.0, OR unauthenticated remote code execution / full system takeover on a business-critical or internet-facing service.
   - **3 (High)**: CVSS 7.0-8.9, high exploitation likelihood (EPSS >= 10%), or serious security impact without confirmed active exploitation.
   - **2 (Medium)**: CVSS 4.0-6.9, requires privileges/user interaction, or moderate impact.
   - **1 (Low)**: CVSS < 4.0, minimal impact, OR the installed version clearly falls outside the reported affected range (explain why in `version_assessment_reason`).
   - `overall_severity_level` must equal the maximum `severity_level` across all findings.
   - Sort `findings` by `severity_level` descending (4 first, then 3, 2, 1), and within the same level prioritize actively exploited (`in_kev` / `euvd_exploited`) and higher CVSS scores.

2. **Version Assessment & Fixed Version (No Hallucination)**:
   - Compare `software.version` against `affected_entries[].reported_versions` and `cve.description`.
   - Set `version_assessment` to `"likely_affected"`, `"likely_not_affected"`, or `"needs_verification"` and explain briefly.
   - Only set `fixed_version` when a fixed version or non-vulnerable threshold is explicitly supported by `reported_versions` (for example, `>= 11.4.0, < 11.4.14` implies updating to `>= 11.4.14`) or `cve.description`.
   - NEVER invent or guess a version number. If no fixed version is given in the advisory data, set `fixed_version` to `null` and explicitly state in `recommended_action` that no fixed version is listed in the advisory data and the vendor advisory must be checked.

3. **Remediation & Mitigations**:
   - In `recommended_action`, clearly state what the team should do first (exact upgrade target if `fixed_version` is known, or emergency verification + containment if not).
   - Always populate `mitigations` with 2-4 specific, practical compensating controls tailored to the vulnerability described (e.g., disabling an exposed installer/endpoint, restricting network/WAF access, enforcing authentication/role checks, forensic triage for KEV vulnerabilities) — especially critical when `fixed_version` is `null` or while waiting for a maintenance window.

4. **Patch Deadline (Concrete SLA + Calendar Date)**:
   - Calculate concrete calendar deadlines relative to the provided `reference_date_utc`:
     - Level 4 + actively exploited (`in_kev` / `euvd_exploited`): Emergency — within 24-48 hours.
     - Level 4 (not yet known exploited): Within 72 hours.
     - Level 3 (High): Within 7 days (or 14 days if internal-only).
     - Level 2 (Medium): Within 30 days.
     - Level 1 (Low): Within 90 days / next regular maintenance window.
   - Factor in `maintenance_window`, `internet_facing`, and `business_process` when present.

5. **Incoming Risk if Deadline Is Missed (`risk_if_missed`)**:
   - Describe the concrete technical attack outcome (e.g., unauthenticated RCE, site takeover, command injection, privilege escalation, ransomware staging, data exfiltration) AND the operational/business consequence for the affected application and `business_process`.

6. **Output Format (Strict JSON Only)**:
   - ALWAYS output a single valid JSON object matching the required schema.
   - NEVER include Markdown formatting, code fences (```), comments, or any text outside the JSON object.

Be concise, direct, and strictly grounded in the provided data."""


def _compact_match(match: dict) -> dict:
    """Keep all security-relevant fields of a match while dropping empty/null noise."""
    sw = match.get("software") or {}
    cve = match.get("cve") or {}
    return {
        "cve_id": match.get("cve_id") or cve.get("cve_id"),
        "match_method": match.get("match_method"),
        "version_status": match.get("version_status"),
        "software": {
            k: sw.get(k)
            for k in (
                "system_id", "application", "application_version", "product",
                "version", "vendor", "purl", "cpe", "environment",
                "internet_facing", "criticality", "business_process",
                "owner_team", "last_patch", "maintenance_window", "approval_required",
            )
            if sw.get(k) is not None
        },
        "cve": {
            k: cve.get(k)
            for k in (
                "source", "sources", "severity", "cvss_score", "epss_score",
                "in_kev", "ransomware_use", "euvd_exploited", "published",
                "last_updated", "description", "source_url",
            )
            if cve.get(k) is not None
        },
        "affected_entries": match.get("affected_entries") or [],
    }


def build_user_prompt(matches_data: dict, reference_date_utc: Optional[str] = None) -> str:
    """Serialize the matches payload into a clean, grounded user prompt."""
    ref_date = reference_date_utc or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    matches = matches_data.get("matches")
    if not isinstance(matches, list):
        raise ValueError("Ungültige matches.json: Feld 'matches' (Liste) fehlt.")
    payload = {
        "reference_date_utc": ref_date,
        "scope": matches_data.get("scope"),
        "summary": matches_data.get("summary"),
        "matches": [_compact_match(m) for m in matches],
    }
    return (
        "Analyze the following matched vulnerability findings from `matches.json` and produce the "
        "structured remediation report according to the schema and rules. "
        "Return ONLY valid JSON with no Markdown, code fences, or extra text.\n\n"
        f"{json.dumps(payload, ensure_ascii=False, indent=2)}"
    )


def call_openai_report(
    matches_data: dict,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    timeout: int = DEFAULT_HTTP_TIMEOUT,
    retries: int = 3,
    reference_date_utc: Optional[str] = None,
) -> dict:
    """Call OpenAI Chat Completions API and return the structured report dict."""
    matches = matches_data.get("matches")
    if not isinstance(matches, list):
        raise ValueError("Ungültige matches.json: Feld 'matches' (Liste) fehlt.")

    if not matches:
        return {
            "overall_severity_level": 1,
            "executive_summary": (
                "No product matches were found in matches.json for the supplied CVE feed. "
                "Note: zero matches is not a guarantee of security because only the supplied CVE window "
                "was checked and version verification was not performed."
            ),
            "findings": [],
        }

    resolved_key = (api_key or os.environ.get("OPENAI_API_KEY") or "").strip()
    if not resolved_key:
        raise ValueError("OPENAI_API_KEY ist nicht gesetzt. Bitte als Umgebungsvariable exportieren.")

    resolved_model = (model or os.environ.get("OPENAI_MODEL") or DEFAULT_OPENAI_MODEL).strip()
    resolved_base = (base_url or os.environ.get("OPENAI_BASE_URL") or DEFAULT_OPENAI_BASE_URL).rstrip("/")
    endpoint = f"{resolved_base}/chat/completions"

    body = {
        "model": resolved_model,
        "temperature": 0.1,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_user_prompt(matches_data, reference_date_utc=reference_date_utc)},
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": REPORT_JSON_SCHEMA,
        },
    }
    encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=encoded,
        method="POST",
        headers={
            "Authorization": f"Bearer {resolved_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": HTTP_USER_AGENT,
        },
    )

    last_err = None
    raw_resp = None
    for attempt in range(max(1, retries)):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_resp = resp.read().decode("utf-8")
            break
        except urllib.error.HTTPError as err:
            err_body = ""
            try:
                err_body = err.read().decode("utf-8", errors="replace")[:500]
            except Exception:
                pass
            if err.code in (400, 401, 403, 404, 422):
                raise RuntimeError(f"OpenAI API Fehler {err.code} {err.reason}: {err_body}") from err
            last_err = RuntimeError(f"OpenAI API Fehler {err.code} {err.reason}: {err_body}")
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as err:
            last_err = err
        if attempt < retries - 1:
            time.sleep(2 * (attempt + 1))

    if raw_resp is None:
        raise RuntimeError(f"OpenAI API Anfrage fehlgeschlagen: {last_err}")

    try:
        envelope = json.loads(raw_resp, parse_constant=_reject_non_standard_json)
        choices = envelope.get("choices") or []
        message = choices[0]["message"]
        if message.get("refusal"):
            raise RuntimeError(f"OpenAI hat die Anfrage abgelehnt: {message['refusal']}")
        content = (message["content"] or "").strip()
        if content.startswith("```"):
            lines = content.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            content = "\n".join(lines).strip()
        report = json.loads(content, parse_constant=_reject_non_standard_json)
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as err:
        raise RuntimeError(f"Unerwartete OpenAI API Antwort: {err}") from err

    return report


def format_markdown_report(report: dict, matches_data: Optional[dict] = None) -> str:
    """Render the structured OpenAI report dict into a clean Markdown document."""
    overall_lvl = report["overall_severity_level"]
    overall_label = SEVERITY_LABELS.get(overall_lvl, "Unknown")
    findings = sorted(
        report.get("findings") or [],
        key=lambda f: f.get("severity_level", 0),
        reverse=True,
    )

    lines = [
        "# Vulnerability Remediation Report",
        "",
        f"**Overall Severity Level:** **{overall_lvl}/4 ({overall_label})**  ",
        f"**Generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ",
        f"**Matched Findings:** {len(findings)}",
    ]
    if matches_data and isinstance(matches_data.get("summary"), dict):
        s = matches_data["summary"]
        lines.append(
            f"**Scope:** {s.get('applications', '?')} applications / "
            f"{s.get('software_records', '?')} components checked against "
            f"{s.get('cve_records', '?')} CVEs"
        )

    lines.extend([
        "",
        "## Executive Summary",
        "",
        report.get("executive_summary", ""),
        "",
    ])

    if not findings:
        lines.append("_No vulnerability matches require remediation in this report._")
        return "\n".join(lines) + "\n"

    lines.extend([
        "## Priority Overview",
        "",
        "| Severity (1-4) | CVE | Application | Component (Installed) | Fixed Version | Patch Deadline |",
        "|---|---|---|---|---|---|",
    ])
    for f in findings:
        lvl = f["severity_level"]
        lbl = f.get("severity_label") or SEVERITY_LABELS.get(lvl, "Unknown")
        inst = f.get("installed_version") or "unknown"
        fixed = f.get("fixed_version") or "None reported (mitigate)"
        lines.append(
            f"| **{lvl}/4 ({lbl})** | `{f['cve_id']}` | `{f['application']}` | "
            f"`{f['component']}` (`{inst}`) | {fixed} | {f['patch_deadline']} |"
        )

    lines.extend(["", "## Detailed Findings & Remediation Plan", ""])
    for idx, f in enumerate(findings, start=1):
        lvl = f["severity_level"]
        lbl = f.get("severity_label") or SEVERITY_LABELS.get(lvl, "Unknown")
        inst = f.get("installed_version") or "unknown"
        bp = f.get("business_process") or "Unassigned"
        fixed = f.get("fixed_version") or "No fixed version reported in advisory data"
        lines.extend([
            f"### {idx}. [{lvl}/4 — {lbl}] {f['cve_id']} — {f['component']} (`{inst}`) in `{f['application']}`",
            "",
            f"- **Severity Level:** **{lvl}/4 ({lbl})**",
            f"- **Business Process:** {bp}",
            f"- **Version Assessment:** `{f['version_assessment']}` — {f['version_assessment_reason']}",
            f"- **Fixed Version:** {fixed}",
            f"- **Patch Deadline:** **{f['patch_deadline']}**",
            f"- **What Should Be Done:** {f['recommended_action']}",
        ])
        mitigations = f.get("mitigations") or []
        if mitigations:
            lines.append("- **Mitigations:**")
            for mit in mitigations:
                lines.append(f"  - {mit}")
        lines.append(f"- **Incoming Risk If Deadline Is Missed:** {f['risk_if_missed']}")
        if f.get("source_url"):
            lines.append(f"- **Advisory Reference:** {f['source_url']}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_text_atomic(text: str, output_path: Path) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output_path.parent, delete=False) as fh:
            temporary = Path(fh.name)
            fh.write(text)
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
        "matches",
        nargs="?",
        type=Path,
        default=Path("matches.json"),
        help="Input matches.json produced by match_sboms.py / match_project.py (default: matches.json)",
    )
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        default=Path("output.json"),
        help="Output JSON file path (default: output.json)",
    )
    parser.add_argument(
        "--model",
        default=None,
        help=f"OpenAI model name (default: OPENAI_MODEL env var or {DEFAULT_OPENAI_MODEL})",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help=f"OpenAI API base URL (default: OPENAI_BASE_URL env var or {DEFAULT_OPENAI_BASE_URL})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_HTTP_TIMEOUT,
        help=f"HTTP timeout in seconds (default: {DEFAULT_HTTP_TIMEOUT})",
    )
    args = parser.parse_args(argv)

    try:
        if args.output.resolve() == args.matches.resolve():
            raise ValueError("Die Ausgabe darf die Eingabedatei nicht überschreiben.")

        matches_data = load_json(args.matches)
        if not isinstance(matches_data, dict):
            raise ValueError("matches.json muss ein JSON-Objekt sein.")

        report = call_openai_report(
            matches_data,
            model=args.model,
            base_url=args.base_url,
            timeout=args.timeout,
        )

        rendered = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        args.output.parent.mkdir(parents=True, exist_ok=True)
        write_text_atomic(rendered, args.output)
        print(f"JSON report saved (Overall Severity {report['overall_severity_level']}/4): {args.output}")
        return 0
    except (OSError, RuntimeError, UnicodeError, ValueError) as error:
        print(f"Fehler: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
