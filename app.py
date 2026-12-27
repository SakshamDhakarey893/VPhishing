"""VPhishing Streamlit SOC Dashboard."""

from __future__ import annotations

import importlib.util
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
    build_structured_report,
    correlate_iocs,
    get_case,
    get_logger,
    init_case_db,
    is_production_environment,
    list_all_iocs,
    list_cases,
    resolve_db_path,
    sanitize_csv_cell,
    save_case,
    update_case_verdict,
    validate_uploaded_eml,
)
from email_triage import run_triage  # noqa: E402
from url_analyzer import submit_urlscan  # noqa: E402

logger = get_logger()
init_case_db()

st.set_page_config(
    page_title="VPhishing | Email Security",
    page_icon=":material/shield:",
    layout="wide",
)


_OIDC_PLACEHOLDERS = frozenset(
    {
        "",
        "your-oidc-client-id",
        "your-oidc-client-secret",
        "replace-with-a-long-random-secret",
        "xxx",
    }
)


def _has_real_oidc_value(value: Any) -> bool:
    """Return True if an OIDC configuration field is non-empty and not a placeholder."""
    return bool(value and str(value).strip().lower() not in _OIDC_PLACEHOLDERS)


def _is_oidc_configured() -> bool:
    """Return True when Authlib and non-placeholder Streamlit OIDC [auth] secrets are present."""
    if importlib.util.find_spec("authlib") is None:
        return False

    try:
        auth_cfg = st.secrets.get("auth", {})
    except Exception:
        return False

    if not auth_cfg:
        return False

    required_fields = (
        "client_id",
        "client_secret",
        "cookie_secret",
        "redirect_uri",
        "server_metadata_url",
    )
    return all(_has_real_oidc_value(auth_cfg.get(field)) for field in required_fields)


def _enforce_access_control() -> str:
    """Enforce mandatory OIDC in production, or optional OIDC / local handle in dev."""
    production = is_production_environment()
    oidc_ready = _is_oidc_configured()

    if production and not oidc_ready:
        logger.error("Production startup blocked: OIDC authentication is not configured.")
        st.title("VPhishing — Configuration Required", anchor=False)
        st.error(
            "Authentication is mandatory in production. Configure OIDC [auth] settings "
            "in .streamlit/secrets.toml and ensure streamlit[auth] (Authlib) is installed "
            "before exposing this service.",
            title="Authentication configuration required",
        )
        st.stop()

    if oidc_ready:
        if not getattr(st.user, "is_logged_in", False):
            st.title("VPhishing sign-in", anchor=False)
            st.info(
                "Authentication is required to access SOC investigation history and IOC records.",
                title="Sign in required",
            )
            if st.button("Sign in with OIDC", type="primary", icon=":material/login:"):
                st.login()
            st.stop()

        user_email = str(getattr(st.user, "email", "") or "").strip().lower()
        user_name = str(getattr(st.user, "name", "") or user_email or "authenticated-analyst").strip()
        try:
            allowed = [
                str(a).strip().lower() for a in st.secrets.get("auth", {}).get("allowed_analysts", [])
            ]
        except Exception:
            allowed = []

        if allowed and user_email not in allowed:
            logger.warning("Unauthorized access attempt denied for user=%s", user_email or "unknown")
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

    # Local workstation development mode only (unreachable in production)
    st.session_state.setdefault("analyst_handle", "local-analyst")
    with st.sidebar:
        st.caption("Access mode: Localhost development (`127.0.0.1`)")
        handle = st.text_input(
            "Analyst handle",
            key="analyst_handle",
            max_chars=64,
            help="Recorded on case history and verdict updates. Configure .streamlit/secrets.toml for OIDC login.",
        )
    return handle.strip() or "local-analyst"


@st.cache_data(ttl=10)
def cached_list_cases(db_path_key: str) -> list[dict[str, Any]]:
    return list_cases(limit=500, db_path=Path(db_path_key))


@st.cache_data(ttl=10)
def cached_get_case(case_id: str, db_path_key: str) -> dict[str, Any] | None:
    return get_case(case_id, db_path=Path(db_path_key))


@st.cache_data(ttl=10)
def cached_list_iocs(
    db_path_key: str,
    case_id: str = "All cases",
    ioc_type: str = "All types",
    reputation: str = "All reputations",
    search: str = "",
) -> list[dict[str, Any]]:
    return list_all_iocs(
        case_id=case_id,
        ioc_type=ioc_type,
        reputation=reputation,
        search=search,
        db_path=Path(db_path_key),
    )


@st.cache_data(ttl=10)
def cached_correlate_iocs(db_path_key: str, case_id: str | None = None) -> list[dict[str, Any]]:
    return correlate_iocs(case_id=case_id, db_path=Path(db_path_key))


def _render_bar_chart(df: pd.DataFrame, title: str, icon: str, alt: str) -> None:
    """Render an ECharts bar chart inside a titled card."""
    with st.card(title, icon=icon):
        if df.empty:
            st.caption("No data available yet.")
        else:
            st.echarts_chart(
                {
                    "tooltip": {"trigger": "axis"},
                    "dataset": {"source": df},
                    "xAxis": {"type": "category"},
                    "yAxis": {"type": "value", "minInterval": 1},
                    "series": [{"type": "bar"}],
                },
                height=210,
                alt=alt,
            )


# -----------------------------
# SESSION STATE & AUTH
# -----------------------------
st.session_state.setdefault("selected_case_id", None)
current_analyst = _enforce_access_control()

# -----------------------------
# HEADER & SIDEBAR
# -----------------------------
st.title("VPhishing SOC Platform", anchor=False)
st.caption("Phishing email triage, IOC enrichment, cross-case correlation, and threat intelligence.")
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

active_db_key = str(resolve_db_path())
all_cases = cached_list_cases(active_db_key)
if all_cases and (
    not st.session_state.selected_case_id
    or not any(c["case_id"] == st.session_state.selected_case_id for c in all_cases)
):
    st.session_state.selected_case_id = all_cases[0]["case_id"]


# -----------------------------
# DASHBOARD PAGE
# -----------------------------
if page == "Dashboard":
    st.header("SOC investigation dashboard", anchor=False)

    if not all_cases:
        st.info(
            "No persisted investigations yet. Open Email Investigation to analyze an .eml file.",
            title="No cases recorded",
        )
    else:
        all_iocs = cached_list_iocs(active_db_key)
        unique_ioc_count = len({(r["ioc_type"], r["ioc_value"]) for r in all_iocs})
        total_cases = len(all_cases)
        pending_cnt = sum(1 for c in all_cases if c["verdict"] == "Pending analyst review")
        malicious_cnt = sum(1 for c in all_cases if c["verdict"] == "Malicious")
        suspicious_cnt = sum(1 for c in all_cases if c["verdict"] == "Suspicious")
        benign_cnt = sum(1 for c in all_cases if c["verdict"] == "Benign")
        high_risk_cnt = sum(
            1 for c in all_cases if c["priority"] in {"HIGH", "CRITICAL"} or c["risk_score"] >= 50
        )

        with st.container(horizontal=True):
            st.metric("Total cases", total_cases, border=True)
            st.metric("Pending review", pending_cnt, border=True)
            st.metric("Malicious", malicious_cnt, border=True)
            st.metric("Suspicious", suspicious_cnt, border=True)
            st.metric("Benign", benign_cnt, border=True)
            st.metric("High risk", high_risk_cnt, border=True, help="Cases scored >= 50 or marked HIGH/CRITICAL")
            st.metric("Unique IOCs", unique_ioc_count, border=True)

        cases_df = pd.DataFrame(all_cases)
        verdict_df = (
            cases_df["verdict"].value_counts().rename_axis("Verdict").reset_index(name="Count")
        )
        priority_df = (
            cases_df["priority"].value_counts().rename_axis("Priority").reset_index(name="Count")
        )
        cases_df["date"] = cases_df["created_at"].str.slice(0, 10)
        timeline_df = (
            cases_df.groupby("date", as_index=False)["case_id"]
            .count()
            .rename(columns={"date": "Date", "case_id": "Cases"})
            .sort_values("Date")
        )

        c1, c2, c3 = st.columns(3)
        with c1:
            _render_bar_chart(
                verdict_df,
                "Cases by verdict",
                ":material/gavel:",
                "Bar chart of investigated cases grouped by analyst verdict",
            )
        with c2:
            _render_bar_chart(
                priority_df,
                "Cases by priority",
                ":material/priority_high:",
                "Bar chart of investigated cases grouped by automated risk priority",
            )
        with c3:
            _render_bar_chart(
                timeline_df,
                "Cases over time",
                ":material/calendar_month:",
                "Bar chart showing number of cases investigated per day",
            )

        if all_iocs:
            ioc_df = pd.DataFrame(all_iocs)
            ioc_type_df = (
                ioc_df["ioc_type"].value_counts().rename_axis("IOC Type").reset_index(name="Count")
            )
            rep_df = (
                ioc_df["reputation"]
                .value_counts()
                .rename_axis("Reputation")
                .reset_index(name="Count")
            )
            ic1, ic2 = st.columns(2)
            with ic1:
                _render_bar_chart(
                    ioc_type_df,
                    "IOC distribution by type",
                    ":material/fingerprint:",
                    "Bar chart of extracted Indicators of Compromise by type",
                )
            with ic2:
                _render_bar_chart(
                    rep_df,
                    "Threat intelligence detection distribution",
                    ":material/radar:",
                    "Bar chart showing IOC reputation counts across offline and threat intel results",
                )

        # Case Management Filters & History
        with st.card("Case management & search", icon=":material/manage_search:"):
            f1, f2, f3, f4 = st.columns(4)
            search_case_id = f1.text_input("Search Case ID", key="flt_case_id", placeholder="CASE-...")
            search_sender = f2.text_input("Search sender", key="flt_sender", placeholder="sender@domain")
            filter_verdict = f3.selectbox(
                "Filter verdict", ["All"] + list(VALID_VERDICTS), key="flt_verdict"
            )
            filter_priority = f4.selectbox(
                "Filter priority", ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"], key="flt_priority"
            )

            s1, s2 = st.columns(2)
            date_options = ["All dates"] + sorted(cases_df["date"].unique().tolist(), reverse=True)
            filter_date = s1.selectbox("Filter date (UTC)", date_options, key="flt_date")
            sort_mode = s2.selectbox(
                "Sort order",
                ["Newest first", "Risk score (high to low)", "Risk score (low to high)"],
                key="flt_sort",
            )

            filtered_cases = all_cases
            if search_case_id.strip():
                q_id = search_case_id.strip().lower()
                filtered_cases = [c for c in filtered_cases if q_id in c["case_id"].lower()]
            if search_sender.strip():
                q_snd = search_sender.strip().lower()
                filtered_cases = [c for c in filtered_cases if q_snd in c["sender"].lower()]
            if filter_verdict != "All":
                filtered_cases = [c for c in filtered_cases if c["verdict"] == filter_verdict]
            if filter_priority != "All":
                filtered_cases = [c for c in filtered_cases if c["priority"] == filter_priority]
            if filter_date != "All dates":
                filtered_cases = [
                    c for c in filtered_cases if c["created_at"].startswith(filter_date)
                ]

            if sort_mode == "Risk score (high to low)":
                filtered_cases = sorted(filtered_cases, key=lambda c: c["risk_score"], reverse=True)
            elif sort_mode == "Risk score (low to high)":
                filtered_cases = sorted(filtered_cases, key=lambda c: c["risk_score"])

            if filtered_cases:
                history_df = pd.DataFrame(filtered_cases)[
                    [
                        "case_id",
                        "created_at",
                        "analyst",
                        "filename",
                        "sender",
                        "risk_score",
                        "priority",
                        "verdict",
                    ]
                ].rename(
                    columns={
                        "case_id": "Case ID",
                        "created_at": "Created (UTC)",
                        "analyst": "Analyst",
                        "filename": "Email File",
                        "sender": "Sender",
                        "risk_score": "Score",
                        "priority": "Priority",
                        "verdict": "Verdict",
                    }
                )
                st.dataframe(
                    history_df,
                    hide_index=True,
                    alt="Filtered table of persisted phishing investigation cases",
                )
            else:
                st.info("No cases match the current search and filter criteria.")

        # Case Inspector & Analyst Verdict Review
        case_options = [c["case_id"] for c in (filtered_cases or all_cases)]
        case_labels = {
            c["case_id"]: f"{c['case_id']} — {c['filename']} ({c['verdict']}, {c['risk_score']}/100)"
            for c in all_cases
        }
        if st.session_state.selected_case_id not in case_options:
            st.session_state.selected_case_id = case_options[0]

        selected_id = st.selectbox(
            "Inspect individual case",
            options=case_options,
            format_func=lambda cid: case_labels.get(cid, cid),
            key="selected_case_id",
        )
        case_record = cached_get_case(selected_id, active_db_key)

        if case_record:
            report = case_record["report"]
            risk = report.get("risk_assessment", {})
            headers = report.get("header_analysis", {})
            iocs = report.get("ioc_results", {})
            att_info = report.get("attachment_analysis", {})
            url_items = report.get("url_analysis", [])

            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Risk score", f"{case_record['risk_score']}/100", border=True)
            col2.metric("Automated priority", case_record["priority"], border=True)
            col3.metric("URLs extracted", len(iocs.get("urls", [])), border=True)
            col4.metric("Attachments", att_info.get("total_attachments", 0), border=True)

            st.progress(case_record["risk_score"] / 100)
            st.caption(
                f"Case ID: `{case_record['case_id']}` | File: `{case_record['filename']}` | "
                f"SHA-256: `{case_record['email_sha256'][:16]}...` | "
                f"External intel: `{'Enabled' if case_record['external_intel_enabled'] else 'Offline'}`"
            )

            left_col, right_col = st.columns([3, 2])
            with left_col.card("Automated findings & headers", icon=":material/fact_check:"):
                auth = headers.get("authentication", {})
                st.caption(
                    f"From: `{headers.get('sender', 'N/A')}` | Return-Path domain: `{headers.get('return_path_domain', 'N/A')}`"
                )
                st.caption(
                    f"SPF: `{auth.get('spf') or ['none']}` | DKIM: `{auth.get('dkim') or ['none']}` | DMARC: `{auth.get('dmarc') or ['none']}`"
                )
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

            # Defanged URLs, Static Attachments, and Cross-Case Correlation
            if url_items:
                with st.card("URL analysis (defanged)", icon=":material/link:"):
                    url_rows = [
                        {
                            "Defanged URL": item.get("static_analysis", {}).get("defanged_url", ""),
                            "Domain": item.get("static_analysis", {}).get("registered_domain", ""),
                            "Findings": ", ".join(item.get("static_analysis", {}).get("findings", []))
                            or "None",
                            "VT Status": item.get("virustotal", {}).get("status", "not_requested"),
                            "URLScan Status": item.get("urlscan", {}).get("status", "not_requested"),
                        }
                        for item in url_items
                    ]
                    st.dataframe(
                        pd.DataFrame(url_rows),
                        hide_index=True,
                        alt="Defanged URL analysis and threat intelligence status for this case",
                    )

            if att_info.get("attachments"):
                with st.card("Attachment static analysis", icon=":material/attach_file:"):
                    att_rows = [
                        {
                            "Filename": att.get("filename", ""),
                            "Detected Type": att.get("actual_file_type", ""),
                            "Size (bytes)": att.get("size_bytes", 0),
                            "SHA-256": att.get("sha256", ""),
                            "Findings": ", ".join(att.get("findings", [])) or "None",
                            "VT Status": att.get("virustotal", {}).get("status", "not_requested"),
                        }
                        for att in att_info["attachments"]
                    ]
                    st.dataframe(
                        pd.DataFrame(att_rows),
                        hide_index=True,
                        alt="Static attachment metadata, SHA-256 hashes, and VirusTotal status",
                    )

            case_corr = cached_correlate_iocs(active_db_key, case_id=selected_id)
            with st.card("Cross-case IOC correlation", icon=":material/hub:"):
                if case_corr:
                    corr_df = pd.DataFrame(case_corr)[
                        ["ioc_type", "ioc_value", "case_count", "related_case_ids", "reputation"]
                    ].rename(
                        columns={
                            "ioc_type": "IOC Type",
                            "ioc_value": "IOC Value",
                            "case_count": "Shared Cases",
                            "related_case_ids": "Related Case IDs",
                            "reputation": "Reputation",
                        }
                    )
                    st.dataframe(
                        corr_df,
                        hide_index=True,
                        alt="Indicators shared across multiple investigated cases",
                    )
                    st.caption(
                        "Note: Shared indicators across emails are supporting correlation evidence, not definitive attribution."
                    )
                else:
                    st.caption("No IOCs in this case appear in other persisted cases yet.")


# -----------------------------
# EMAIL INVESTIGATION PAGE
# -----------------------------
elif page == "Email Investigation":
    st.header("Email investigation", anchor=False)
    st.caption(
        "Workflow: Upload .eml -> Validate -> Analyze headers, URLs & attachments -> Extract IOCs -> Optional Threat Intel -> Risk score -> Save to SQLite."
    )

    uploaded_file = st.file_uploader(
        "Upload a suspicious email (.eml, max 10 MB)",
        type=["eml"],
        key="eml_uploader",
        help="Emails are parsed in temporary isolated storage and never executed.",
    )

    with st.container(border=True):
        use_apis = st.checkbox(
            "Enable passive external threat intelligence lookups (VirusTotal / URLScan.io)",
            value=False,
            key="enable_external_apis",
            help="Queries existing VirusTotal reports (hash/URL/domain) and historical URLScan records. Never uploads files.",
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
            st.session_state["last_investigation_report"] = report
            st.cache_data.clear()
            st.success(
                f"Investigation saved under {case_id}. Review findings below or on the Dashboard."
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

    last_report = st.session_state.get("last_investigation_report")
    if last_report:
        extracted_urls = last_report.get("ioc_results", {}).get("urls", [])
        if extracted_urls:
            with st.card("Optional URLScan.io private submission (explicit per-URL approval)", icon=":material/travel_explore:"):
                chosen_url = st.selectbox(
                    "Select a single URL to submit to URLScan.io (private scan)",
                    options=extracted_urls,
                    key="urlscan_submit_target",
                )
                confirm_url_sub = st.checkbox(
                    "I explicitly approve submitting this specific URL to URLScan.io",
                    value=False,
                    key="confirm_single_urlscan_submit",
                )
                if st.button(
                    "Submit selected URL",
                    disabled=not confirm_url_sub,
                    icon=":material/send:",
                    key="submit_single_urlscan_btn",
                ):
                    sub_res = submit_urlscan(chosen_url, confirm_submit=True)
                    if sub_res.get("status") == "submitted":
                        st.success(f"Submitted private scan. Result URL: {sub_res.get('result_url')}")
                    else:
                        st.warning(f"URLScan status: {sub_res.get('status')} — {sub_res.get('message') or sub_res.get('reason')}")


# -----------------------------
# IOC TRACKER PAGE
# -----------------------------
elif page == "IOC Tracker":
    st.header("IOC tracker & correlation", anchor=False)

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
        rep_filter_opts = ["All reputations", "malicious", "suspicious", "clean", "unknown"]

        f1, f2, f3, f4 = st.columns(4)
        case_filter = f1.selectbox("Case ID", case_filter_opts, key="ioc_case_filter")
        type_filter = f2.selectbox("IOC type", type_filter_opts, key="ioc_type_filter")
        rep_filter = f3.selectbox("Reputation", rep_filter_opts, key="ioc_rep_filter")
        search_ioc = f4.text_input("Search IOC", key="ioc_search_input", placeholder="domain, URL, hash...")

        ioc_rows = cached_list_iocs(active_db_key, case_filter, type_filter, rep_filter, search_ioc)
        if not ioc_rows:
            st.info("No IOCs match the current filters.")
        else:
            df = pd.DataFrame(ioc_rows)[
                [
                    "case_id",
                    "filename",
                    "ioc_type",
                    "ioc_value",
                    "source",
                    "reputation",
                    "provider",
                    "detection_info",
                    "related_case_count",
                    "investigated_at",
                ]
            ].rename(
                columns={
                    "case_id": "Case ID",
                    "filename": "Email File",
                    "ioc_type": "IOC Type",
                    "ioc_value": "IOC Value",
                    "source": "Source",
                    "reputation": "Reputation",
                    "provider": "Provider",
                    "detection_info": "Detection Info",
                    "related_case_count": "Related Cases",
                    "investigated_at": "Investigated (UTC)",
                }
            )
            st.dataframe(
                df,
                hide_index=True,
                alt="Persisted Indicators of Compromise with enrichment, provider, and case counts",
            )

            safe_df = df.map(sanitize_csv_cell)
            csv_data = safe_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                "Download sanitized IOC CSV",
                data=csv_data,
                file_name="vphishing_iocs.csv",
                mime="text/csv",
                icon=":material/download:",
            )

        correlations = cached_correlate_iocs(active_db_key)
        with st.card("Cross-case IOC correlations (repeated indicators)", icon=":material/hub:"):
            if correlations:
                corr_df = pd.DataFrame(correlations)[
                    ["ioc_type", "ioc_value", "case_count", "related_case_ids", "reputation", "correlation_note"]
                ].rename(
                    columns={
                        "ioc_type": "IOC Type",
                        "ioc_value": "IOC Value",
                        "case_count": "Case Count",
                        "related_case_ids": "Related Case IDs",
                        "reputation": "Reputation",
                        "correlation_note": "Analyst Guidance",
                    }
                )
                st.dataframe(
                    corr_df,
                    hide_index=True,
                    alt="Indicators shared across two or more distinct phishing cases",
                )
            else:
                st.caption("No repeated IOCs observed across multiple cases yet.")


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
        case_record = cached_get_case(selected_id, active_db_key)
        if case_record:
            structured = build_structured_report(case_record)
            st.write(
                f"**Case ID:** `{case_record['case_id']}` | "
                f"**Sender:** `{structured['email_sender']}` | "
                f"**Verdict:** `{structured['analyst_verdict']}` | "
                f"**Score:** `{structured['risk_score']}/100 ({structured['priority']})`"
            )

            dl1, dl2 = st.columns(2)
            dl1.download_button(
                "Download structured SOC report (JSON)",
                data=json.dumps(structured, indent=4),
                file_name=f"{case_record['case_id']}_soc_report.json",
                mime="application/json",
                icon=":material/download:",
                width="stretch",
            )
            dl2.download_button(
                "Download raw triage payload (JSON)",
                data=json.dumps(case_record["report"], indent=4),
                file_name=f"{case_record['case_id']}_raw_report.json",
                mime="application/json",
                icon=":material/download:",
                width="stretch",
            )

            with st.expander("Preview structured SOC report"):
                st.json(structured)

# -----------------------------
# FOOTER
# -----------------------------
st.divider()
st.caption("VPhishing | Defensive SOC Email Triage & Threat Intelligence Platform")
