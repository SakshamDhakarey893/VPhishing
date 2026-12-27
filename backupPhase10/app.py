"""VPhishing Streamlit SOC Dashboard."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

# Allow app.py to import modules from src/
PROJECT_ROOT = Path(__file__).resolve().parent
SRC_PATH = PROJECT_ROOT / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from case_store import (  # noqa: E402
    MAX_EML_SIZE_BYTES,
    VALID_VERDICTS,
    get_case,
    get_logger,
    init_case_db,
    list_all_iocs,
    list_cases,
    sanitize_csv_cell,
    save_case,
    update_case_verdict,
    validate_uploaded_eml,
)
from email_triage import run_triage  # noqa: E402

logger = get_logger()
init_case_db()

st.set_page_config(
    page_title="VPhishing | Email Security",
    page_icon=":material/shield:",
    layout="wide",
)


def _is_oidc_configured() -> bool:
    """Return True when Streamlit OIDC [auth] secrets are configured."""
    secrets_file = PROJECT_ROOT / ".streamlit" / "secrets.toml"
    if not secrets_file.exists():
        return False
    try:
        auth_cfg = st.secrets.get("auth", {})
        return bool(auth_cfg and auth_cfg.get("client_id") and auth_cfg.get("redirect_uri"))
    except Exception:
        return False


def _enforce_access_control() -> str:
    """Enforce OIDC authentication when configured, or local workstation attribution."""
    if _is_oidc_configured():
        if not getattr(st.user, "is_logged_in", False):
            st.title("VPhishing sign-in", anchor=False)
            st.info(
                "Authentication is required to access SOC investigation history and IOC records.",
                title="Sign in required",
            )
            if st.button("Sign in with OIDC", type="primary", icon=":material/login:"):
                st.login()
            st.stop()

        user_email = str(getattr(st.user, "email", "") or "").lower()
        user_name = str(getattr(st.user, "name", "") or user_email or "authenticated-analyst")
        try:
            allowed = [
                str(a).lower() for a in st.secrets.get("auth", {}).get("allowed_analysts", [])
            ]
        except Exception:
            allowed = []

        if allowed and user_email not in allowed:
            logger.warning("Unauthorized access attempt denied for user=%s", user_email)
            st.error(
                "Your account is not listed in the authorized SOC analysts allowlist.",
                title="Access denied",
            )
            if st.button("Sign out", icon=":material/logout:"):
                st.logout()
            st.stop()

        with st.sidebar:
            st.caption(f"Signed in: {user_name}")
            if st.button("Sign out", icon=":material/logout:", width="stretch"):
                st.logout()
        return user_email or user_name

    st.session_state.setdefault("analyst_handle", "local-analyst")
    with st.sidebar:
        st.caption("Access mode: Localhost workstation (`127.0.0.1`)")
        handle = st.text_input(
            "Analyst handle",
            key="analyst_handle",
            max_chars=64,
            help="Recorded on case history and verdict updates. Configure .streamlit/secrets.toml for OIDC login.",
        )
    return handle.strip() or "local-analyst"


@st.cache_data(ttl=10)
def cached_list_cases() -> list[dict[str, Any]]:
    return list_cases(limit=200)


@st.cache_data(ttl=10)
def cached_get_case(case_id: str) -> dict[str, Any] | None:
    return get_case(case_id)


@st.cache_data(ttl=10)
def cached_list_iocs(case_id: str, ioc_type: str) -> list[dict[str, Any]]:
    return list_all_iocs(case_id=case_id, ioc_type=ioc_type)


# -----------------------------
# SESSION STATE & AUTH
# -----------------------------
st.session_state.setdefault("selected_case_id", None)
current_analyst = _enforce_access_control()

# -----------------------------
# HEADER & SIDEBAR
# -----------------------------
st.title("VPhishing", anchor=False)
st.caption("Phishing email analysis, case triage, and threat intelligence platform.")
st.divider()

with st.sidebar:
    st.subheader("VPhishing SOC", anchor=False)
    page = st.radio(
        "Navigation",
        [
            "Dashboard",
            "Email Investigation",
            "IOC Tracker",
            "Reports",
        ],
        key="nav_page",
    )
    st.divider()
    st.caption(f"Max upload: {MAX_EML_SIZE_BYTES // (1024 * 1024)} MB (.eml only)")
    st.caption("Static inspection only; raw uploads are never retained.")

all_cases = cached_list_cases()
if all_cases and (
    not st.session_state.selected_case_id
    or not any(c["case_id"] == st.session_state.selected_case_id for c in all_cases)
):
    st.session_state.selected_case_id = all_cases[0]["case_id"]


# -----------------------------
# DASHBOARD PAGE
# -----------------------------
if page == "Dashboard":
    st.header("Investigation dashboard", anchor=False)

    if not all_cases:
        st.info(
            "No persisted investigations yet. Open Email Investigation to analyze an .eml file.",
            title="No cases recorded",
        )
    else:
        total_cases = len(all_cases)
        malicious_cnt = sum(1 for c in all_cases if c["verdict"] == "Malicious")
        pending_cnt = sum(1 for c in all_cases if c["verdict"] == "Pending analyst review")
        high_crit_cnt = sum(1 for c in all_cases if c["priority"] in {"HIGH", "CRITICAL"})

        with st.container(horizontal=True):
            st.metric("Total cases", total_cases, border=True)
            st.metric("Malicious verdicts", malicious_cnt, border=True)
            st.metric("Pending review", pending_cnt, border=True)
            st.metric("High / Critical priority", high_crit_cnt, border=True)

        verdict_counts = (
            pd.DataFrame(all_cases)["verdict"]
            .value_counts()
            .rename_axis("Verdict")
            .reset_index(name="Count")
        )
        with st.card("Verdict distribution", icon=":material/donut_large:"):
            st.echarts_chart(
                {
                    "tooltip": {"trigger": "item"},
                    "dataset": {"source": verdict_counts},
                    "xAxis": {"type": "category"},
                    "yAxis": {"type": "value", "minInterval": 1},
                    "series": [{"type": "bar", "name": "Cases"}],
                },
                height=220,
                alt="Bar chart showing number of investigated cases by analyst verdict",
            )

        case_options = [c["case_id"] for c in all_cases]
        case_labels = {
            c["case_id"]: f"{c['case_id']} — {c['filename']} ({c['verdict']}, {c['risk_score']}/100)"
            for c in all_cases
        }
        selected_id = st.selectbox(
            "Active investigation case",
            options=case_options,
            format_func=lambda cid: case_labels.get(cid, cid),
            key="selected_case_id",
        )
        case_record = cached_get_case(selected_id)

        if case_record:
            report = case_record["report"]
            risk = report["risk_assessment"]
            iocs = report["ioc_results"]
            att_total = report.get("attachment_analysis", {}).get("total_attachments", 0)

            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Risk score", f"{case_record['risk_score']}/100", border=True)
            col2.metric("Automated priority", case_record["priority"], border=True)
            col3.metric("URLs extracted", len(iocs.get("urls", [])), border=True)
            col4.metric("Attachments", att_total, border=True)

            st.progress(case_record["risk_score"] / 100)
            st.caption(
                f"Case ID: `{case_record['case_id']}` | File: `{case_record['filename']}` | "
                f"SHA-256: `{case_record['email_sha256'][:16]}...` | "
                f"External intel: `{'Enabled' if case_record['external_intel_enabled'] else 'Offline'}`"
            )

            left_col, right_col = st.columns([3, 2])
            with left_col.card("Automated findings", icon=":material/fact_check:"):
                reasons = risk.get("reasons", [])
                if reasons:
                    for reason in reasons:
                        st.warning(reason)
                else:
                    st.success("No configured risk indicators detected.")

            with right_col.card("Analyst verdict review", icon=":material/gavel:"):
                with st.form("analyst_verdict_form", border=False):
                    current_verdict = case_record["verdict"]
                    verdict_idx = (
                        VALID_VERDICTS.index(current_verdict)
                        if current_verdict in VALID_VERDICTS
                        else 0
                    )
                    new_verdict = st.selectbox(
                        "Analyst verdict",
                        options=list(VALID_VERDICTS),
                        index=verdict_idx,
                        key="verdict_select",
                    )
                    new_notes = st.text_area(
                        "Analyst triage notes",
                        value=case_record.get("analyst_notes", ""),
                        max_chars=2000,
                        placeholder="Record header observations, false-positive rationale, or containment actions...",
                        key="verdict_notes_input",
                    )
                    save_clicked = st.form_submit_button(
                        "Save analyst verdict",
                        type="primary",
                        icon=":material/save:",
                        width="stretch",
                    )

                if save_clicked:
                    try:
                        updated = update_case_verdict(
                            case_id=selected_id,
                            verdict=new_verdict,
                            analyst_notes=new_notes,
                            analyst=current_analyst,
                        )
                        if updated:
                            logger.info(
                                "Updated verdict case_id=%s verdict=%s analyst=%s",
                                selected_id,
                                new_verdict,
                                current_analyst,
                            )
                            st.cache_data.clear()
                            st.success(f"Saved verdict '{new_verdict}' for {selected_id}.")
                            st.rerun()
                        else:
                            st.error("Selected case could not be found in SQLite.")
                    except Exception as exc:
                        logger.exception("Failed updating verdict for case_id=%s", selected_id)
                        st.error(f"Could not save verdict: {exc}", title="Database error")

        with st.card("Persisted investigation history", icon=":material/history:"):
            history_df = pd.DataFrame(all_cases)[
                [
                    "case_id",
                    "created_at",
                    "analyst",
                    "filename",
                    "risk_score",
                    "priority",
                    "verdict",
                    "external_intel_enabled",
                ]
            ].rename(
                columns={
                    "case_id": "Case ID",
                    "created_at": "Created (UTC)",
                    "analyst": "Analyst",
                    "filename": "Email File",
                    "risk_score": "Score",
                    "priority": "Priority",
                    "verdict": "Verdict",
                    "external_intel_enabled": "External Intel",
                }
            )
            st.dataframe(
                history_df,
                hide_index=True,
                alt="Table of persisted phishing investigation cases stored in SQLite",
            )


# -----------------------------
# EMAIL INVESTIGATION PAGE
# -----------------------------
elif page == "Email Investigation":
    st.header("Email investigation", anchor=False)

    uploaded_file = st.file_uploader(
        "Upload a suspicious email (.eml, max 10 MB)",
        type=["eml"],
        key="eml_uploader",
    )

    with st.container(border=True):
        use_apis = st.checkbox(
            "Enable external threat intelligence lookups (VirusTotal / URLScan.io)",
            value=False,
            key="enable_external_apis",
        )
        confirm_disclosure = True
        if use_apis:
            st.warning(
                "Enabling external threat intelligence transmits extracted URLs, domains, "
                "and attachment SHA-256 hashes to third-party APIs. Do not enable this for "
                "confidential internal emails unless disclosure is approved.",
                title="Third-party indicator disclosure warning",
            )
            confirm_disclosure = st.checkbox(
                "I confirm extracted indicators may be queried against external services",
                value=False,
                key="confirm_external_disclosure",
            )
        else:
            st.caption("Offline static mode active: zero indicators leave this workstation.")

    can_start = uploaded_file is not None and (not use_apis or confirm_disclosure)
    if st.button(
        "Start investigation",
        type="primary",
        icon=":material/play_arrow:",
        disabled=not can_start,
        key="start_investigation_btn",
    ):
        try:
            raw_bytes = uploaded_file.getvalue()
            validation = validate_uploaded_eml(
                filename=uploaded_file.name,
                raw_bytes=raw_bytes,
                mime_type=getattr(uploaded_file, "type", ""),
            )

            with st.spinner("Running static email triage..."):
                with tempfile.TemporaryDirectory() as temp_dir:
                    temp_path = Path(temp_dir) / "uploaded_email.eml"
                    temp_path.write_bytes(raw_bytes)
                    report = run_triage(str(temp_path), use_apis=use_apis)

            case_id = save_case(
                report=report,
                safe_filename=validation["safe_filename"],
                email_sha256=validation["email_sha256"],
                analyst=current_analyst,
                external_intel_enabled=use_apis,
            )
            logger.info(
                "Investigation completed case_id=%s file=%s sha256=%s score=%s external_intel=%s analyst=%s",
                case_id,
                validation["safe_filename"],
                validation["email_sha256"][:16],
                report.get("risk_assessment", {}).get("risk_score"),
                use_apis,
                current_analyst,
            )
            st.session_state.selected_case_id = case_id
            st.cache_data.clear()
            st.success(
                f"Investigation saved under {case_id}. Switch to Dashboard to review and assign a verdict."
            )
        except ValueError as val_err:
            logger.warning("Upload validation rejected file=%s reason=%s", uploaded_file.name, val_err)
            st.error(str(val_err), title="Invalid email upload")
        except Exception:
            logger.exception("Unexpected failure during investigation file=%s", uploaded_file.name)
            st.error(
                "An unexpected error occurred while analyzing the email. Check logs/vphishing.log for details.",
                title="Investigation failed",
            )


# -----------------------------
# IOC TRACKER PAGE
# -----------------------------
elif page == "IOC Tracker":
    st.header("IOC tracker", anchor=False)

    if not all_cases:
        st.info("Run an email investigation first to populate persisted IOCs.")
    else:
        case_filter_opts = ["All cases"] + [c["case_id"] for c in all_cases]
        type_filter_opts = [
            "All types",
            "urls",
            "domains",
            "ip_addresses",
            "email_addresses",
            "sha256_hashes",
        ]
        f1, f2 = st.columns(2)
        case_filter = f1.selectbox("Filter by case ID", case_filter_opts, key="ioc_case_filter")
        type_filter = f2.selectbox("Filter by IOC type", type_filter_opts, key="ioc_type_filter")

        ioc_rows = cached_list_iocs(case_filter, type_filter)
        if not ioc_rows:
            st.info("No IOCs match the current filters.")
        else:
            df = pd.DataFrame(ioc_rows).rename(
                columns={
                    "case_id": "Case ID",
                    "filename": "Email File",
                    "verdict": "Case Verdict",
                    "ioc_type": "IOC Type",
                    "ioc_value": "IOC Value",
                }
            )
            st.dataframe(
                df,
                hide_index=True,
                alt="Persisted Indicators of Compromise extracted across investigated emails",
            )

            safe_df = df.map(sanitize_csv_cell)
            csv_data = safe_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                "Download IOC CSV",
                data=csv_data,
                file_name="vphishing_iocs.csv",
                mime="text/csv",
                icon=":material/download:",
            )


# -----------------------------
# REPORTS PAGE
# -----------------------------
elif page == "Reports":
    st.header("Investigation reports", anchor=False)

    if not all_cases:
        st.info("No investigation reports saved yet.")
    else:
        case_options = [c["case_id"] for c in all_cases]
        selected_id = st.selectbox(
            "Select case to export",
            options=case_options,
            key="report_case_select",
        )
        case_record = cached_get_case(selected_id)
        if case_record:
            st.write(
                f"**Case ID:** `{case_record['case_id']}` | "
                f"**File:** `{case_record['filename']}` | "
                f"**Verdict:** `{case_record['verdict']}`"
            )
            json_data = json.dumps(case_record["report"], indent=4)
            st.download_button(
                "Download full JSON report",
                data=json_data,
                file_name=f"{case_record['case_id']}_report.json",
                mime="application/json",
                icon=":material/download:",
            )
            st.success("Report is ready for export.")

# -----------------------------
# FOOTER
# -----------------------------
st.divider()
st.caption("VPhishing | Defensive SOC Email Triage Platform")
