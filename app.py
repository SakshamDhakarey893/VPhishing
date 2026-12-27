"""VPhishing Streamlit SOC Dashboard."""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

# Allow app.py to import consistently via src.* packages
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.auth import (  # noqa: E402
    AuthContext,
    AuthorizationError,
    build_local_dev_context,
    detect_oidc_provider,
    has_permission,
    resolve_oidc_auth_context,
)
from src.case_store import (  # noqa: E402
    MAX_EML_SIZE_BYTES,
    VALID_ORG_ROLES,
    VALID_VERDICTS,
    add_organization_member,
    build_structured_report,
    correlate_iocs,
    create_organization_as_platform_admin,
    get_case,
    get_logger,
    get_organization,
    init_case_db,
    is_postgres_required,
    is_production_environment,
    list_all_iocs,
    list_audit_logs_authorized,
    list_cases,
    list_organization_members,
    list_organizations_as_platform_admin,
    record_audit_event,
    remove_organization_member,
    resolve_database_url,
    resolve_db_path,
    sanitize_csv_cell,
    save_case,
    update_case_verdict,
    update_organization_member_role,
    update_organization_settings,
    validate_uploaded_eml,
)
from src.email_triage import run_triage_authorized, submit_urlscan_authorized  # noqa: E402
from src.migrations import verify_postgres_connection_and_schema  # noqa: E402

logger = get_logger()
# Only initialize local SQLite schema automatically in local development mode;
# production PostgreSQL requires explicit 'python -m src.migrations migrate'.
if not is_production_environment() and not resolve_database_url():
    init_case_db()

st.set_page_config(
    page_title="VPhishing | Email Security",
    page_icon=":material/shield:",
    layout="wide",
)


import json  # noqa: E402


def _active_storage_key() -> str:
    """Return cache-partition key for the active PostgreSQL or SQLite backend."""
    if resolve_database_url():
        return "postgresql"
    return str(resolve_db_path())


def _db_path_arg(storage_key: str) -> Path | None:
    return None if storage_key == "postgresql" else Path(storage_key)


def _get_auth_secrets() -> dict[str, Any]:
    try:
        cfg = st.secrets.get("auth", {})
        return dict(cfg) if cfg else {}
    except Exception:
        return {}


def _is_oidc_configured() -> bool:
    """Return True when Authlib and valid Streamlit OIDC/Auth0 [auth] secrets exist."""
    ready, _ = detect_oidc_provider(_get_auth_secrets())
    return ready


def _clear_tenant_session_state(clear_auth_tracking: bool = False) -> None:
    """Clear case, report, filter, and form UI state on org switch or logout."""
    tenant_keys = (
        "selected_case_id",
        "last_investigation_report",
        "urlscan_submit_target",
        "confirm_single_urlscan_submit",
        "verdict_select",
        "verdict_notes_input",
        "flt_case_id",
        "flt_sender",
        "ioc_case_filter",
        "report_case_select",
        "confirm_remove_member",
        "member_to_remove_select",
    )
    for key in tenant_keys:
        st.session_state.pop(key, None)
    if clear_auth_tracking:
        for key in ("active_organization_id", "org_switcher_choice", "_audit_login_key"):
            st.session_state.pop(key, None)


def _audit_export(
    auth_ctx: AuthContext,
    storage_key: str,
    action: str,
    resource_type: str,
    resource_id: str,
) -> None:
    """Callback that logs user-triggered report or CSV downloads without storing payload data."""
    try:
        record_audit_event(
            action=action,
            actor_email=auth_ctx.email,
            organization_id=auth_ctx.organization_id,
            actor_user_id=auth_ctx.user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome="success",
            details={"role": auth_ctx.role},
            db_path=_db_path_arg(storage_key),
        )
    except Exception:
        logger.exception("Failed recording export audit event action=%s", action)


def _verify_postgres_ready_cached(db_url: str, ttl_seconds: float = 120.0) -> tuple[bool, str]:
    """Verify PostgreSQL connectivity/schema, caching positive checks per session."""
    cached = st.session_state.get("_pg_schema_verified")
    now = time.monotonic()
    if (
        isinstance(cached, tuple)
        and len(cached) == 2
        and cached[0] == db_url
        and (now - float(cached[1])) < ttl_seconds
    ):
        return True, "ok"

    pg_ok, pg_msg = verify_postgres_connection_and_schema(db_url)
    if pg_ok:
        st.session_state["_pg_schema_verified"] = (db_url, now)
    else:
        st.session_state.pop("_pg_schema_verified", None)
    return pg_ok, pg_msg


def _enforce_access_control() -> AuthContext:
    """Enforce mandatory Auth0/OIDC, PostgreSQL readiness, and server-derived tenancy."""
    production = is_production_environment()
    auth_cfg = _get_auth_secrets()
    oidc_ready, provider_name = detect_oidc_provider(auth_cfg)

    if production and not oidc_ready:
        logger.error("Production startup blocked: OIDC authentication is not configured.")
        st.title("VPhishing — Configuration Required", anchor=False)
        st.error(
            "Authentication is mandatory in production. Configure Auth0 OIDC [auth] settings "
            "in .streamlit/secrets.toml and ensure streamlit[auth] (Authlib) is installed "
            "before exposing this service.",
            title="Authentication configuration required",
        )
        st.stop()

    db_url = resolve_database_url()
    if production and is_postgres_required():
        if not db_url:
            logger.error("Production startup blocked: DATABASE_URL is not configured.")
            st.title("VPhishing — Database Configuration Required", anchor=False)
            st.error(
                "PostgreSQL DATABASE_URL is required in production. Temporary SQLite is "
                "supported only for local workstation development. Configure DATABASE_URL and "
                "run 'python -m src.migrations migrate' before starting the application.",
                title="PostgreSQL configuration required",
            )
            st.stop()

        pg_ok, pg_msg = _verify_postgres_ready_cached(db_url)
        if not pg_ok:
            logger.error("Production startup blocked: %s", pg_msg)
            st.title("VPhishing — Database Not Ready", anchor=False)
            st.error(pg_msg, title="Database readiness check failed")
            st.stop()
    elif db_url:
        pg_ok, pg_msg = _verify_postgres_ready_cached(db_url)
        if not pg_ok:
            logger.error("PostgreSQL readiness check failed: %s", pg_msg)
            st.error(pg_msg, title="Database readiness check failed")
            st.stop()

    if oidc_ready:
        if not getattr(st.user, "is_logged_in", False):
            _clear_tenant_session_state(clear_auth_tracking=True)
            st.title("VPhishing sign-in", anchor=False)
            st.info(
                "Authentication is required to access SOC investigation history and IOC records.",
                title="Sign in required",
            )
            if st.button("Sign in with OIDC", type="primary", icon=":material/login:"):
                if provider_name:
                    st.login(provider_name)
                else:
                    st.login()
            st.stop()

        requested_org = st.session_state.get("org_switcher_choice")
        auth_ctx, auth_error = resolve_oidc_auth_context(
            user_info=st.user,
            auth_secrets=auth_cfg,
            requested_organization_id=requested_org,
        )
        if auth_ctx is None:
            logger.warning(
                "Access denied for authenticated principal user=%s reason=%s",
                str(getattr(st.user, "email", "") or "unknown"),
                auth_error,
            )
            st.error(auth_error, title="Access denied")
            if st.button("Sign out", icon=":material/logout:"):
                _clear_tenant_session_state(clear_auth_tracking=True)
                st.logout()
            st.stop()

        assert auth_ctx is not None
        login_key = f"{auth_ctx.user_id}:{auth_ctx.auth0_sub}"
        if st.session_state.get("_audit_login_key") != login_key:
            record_audit_event(
                action="login_success",
                actor_email=auth_ctx.email,
                organization_id=auth_ctx.organization_id,
                actor_user_id=auth_ctx.user_id,
                resource_type="session",
                resource_id=auth_ctx.organization_id,
                outcome="success",
                details={"role": auth_ctx.role},
            )
            st.session_state["_audit_login_key"] = login_key

        prev_org = st.session_state.get("active_organization_id")
        if prev_org and prev_org != auth_ctx.organization_id:
            _clear_tenant_session_state(clear_auth_tracking=False)
            record_audit_event(
                action="organization_switched",
                actor_email=auth_ctx.email,
                organization_id=auth_ctx.organization_id,
                actor_user_id=auth_ctx.user_id,
                resource_type="organization",
                resource_id=auth_ctx.organization_id,
                outcome="success",
                details={
                    "from_organization_id": prev_org,
                    "to_organization_id": auth_ctx.organization_id,
                },
            )
        st.session_state["active_organization_id"] = auth_ctx.organization_id

        with st.sidebar:
            st.caption(f"Signed in: {auth_ctx.display_name}")
            st.caption(f"Organization: {auth_ctx.organization_name} ({auth_ctx.role})")
            if len(auth_ctx.memberships) > 1 and not getattr(st.user, "org_id", None):
                org_labels = {
                    m["organization_id"]: f"{m['organization_name']} ({m['role']})"
                    for m in auth_ctx.memberships
                }
                org_ids = list(org_labels.keys())
                cur_idx = (
                    org_ids.index(auth_ctx.organization_id)
                    if auth_ctx.organization_id in org_ids
                    else 0
                )
                st.selectbox(
                    "Switch organization",
                    options=org_ids,
                    index=cur_idx,
                    format_func=lambda oid: org_labels.get(oid, oid),
                    key="org_switcher_choice",
                )
            if st.button("Sign out", icon=":material/logout:", width="stretch"):
                _clear_tenant_session_state(clear_auth_tracking=True)
                st.logout()
        return auth_ctx

    # Local workstation development mode only (unreachable in production)
    st.session_state.setdefault("analyst_handle", "local-analyst")
    with st.sidebar:
        st.caption("Access mode: Localhost development (`127.0.0.1`)")
        handle = st.text_input(
            "Analyst handle",
            key="analyst_handle",
            max_chars=64,
            help="Recorded on case history and verdict updates. Configure .streamlit/secrets.toml for Auth0 OIDC login.",
        )
    local_ctx = build_local_dev_context(handle)
    local_org = get_organization(local_ctx.organization_id)
    if local_org is not None:
        return AuthContext(
            authenticated=local_ctx.authenticated,
            auth_mode=local_ctx.auth_mode,
            user_id=local_ctx.user_id,
            auth0_sub=local_ctx.auth0_sub,
            email=local_ctx.email,
            display_name=local_ctx.display_name,
            is_platform_admin=local_ctx.is_platform_admin,
            organization_id=local_ctx.organization_id,
            organization_name=str(local_org.get("name", local_ctx.organization_name)),
            organization_slug=str(local_org.get("slug", local_ctx.organization_slug)),
            allow_external_intel=bool(local_org.get("allow_external_intel", 1)),
            role=local_ctx.role,
            memberships=local_ctx.memberships,
        )
    return local_ctx


@st.cache_data(ttl=60, show_spinner=False)
def cached_list_cases(
    storage_key: str,
    organization_id: str,
    role_key: str,
    _auth_ctx: AuthContext,
) -> list[dict[str, Any]]:
    del role_key
    return list_cases(
        limit=500,
        organization_id=organization_id,
        db_path=_db_path_arg(storage_key),
        auth_context=_auth_ctx,
    )


@st.cache_data(ttl=60, show_spinner=False)
def cached_get_case(
    case_id: str,
    storage_key: str,
    organization_id: str,
    role_key: str,
    _auth_ctx: AuthContext,
) -> dict[str, Any] | None:
    del role_key
    return get_case(
        case_id,
        organization_id=organization_id,
        db_path=_db_path_arg(storage_key),
        auth_context=_auth_ctx,
    )


@st.cache_data(ttl=60, show_spinner=False)
def cached_list_iocs(
    storage_key: str,
    organization_id: str,
    role_key: str,
    _auth_ctx: AuthContext,
    case_id: str = "All cases",
    ioc_type: str = "All types",
    reputation: str = "All reputations",
    search: str = "",
) -> list[dict[str, Any]]:
    del role_key
    return list_all_iocs(
        case_id=case_id,
        ioc_type=ioc_type,
        reputation=reputation,
        search=search,
        organization_id=organization_id,
        db_path=_db_path_arg(storage_key),
        auth_context=_auth_ctx,
    )


@st.cache_data(ttl=60, show_spinner=False)
def cached_correlate_iocs(
    storage_key: str,
    organization_id: str,
    role_key: str,
    _auth_ctx: AuthContext,
    case_id: str | None = None,
) -> list[dict[str, Any]]:
    del role_key
    return correlate_iocs(
        case_id=case_id,
        organization_id=organization_id,
        db_path=_db_path_arg(storage_key),
        auth_context=_auth_ctx,
    )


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
auth_ctx = _enforce_access_control()
st.session_state.setdefault("selected_case_id", None)
current_analyst = auth_ctx.email
active_org_id = auth_ctx.organization_id
active_role_key = f"{auth_ctx.role}:{int(auth_ctx.is_platform_admin)}"

# -----------------------------
# HEADER & SIDEBAR
# -----------------------------
st.title("VPhishing SOC Platform", anchor=False)
st.caption("Phishing email triage, IOC enrichment, cross-case correlation, and threat intelligence.")
st.divider()

nav_options: list[str] = ["Dashboard"]
if has_permission(auth_ctx.role, "investigate_email"):
    nav_options.append("Email Investigation")
nav_options.append("IOC Tracker")
if has_permission(auth_ctx.role, "export_reports"):
    nav_options.append("Reports")
if (
    has_permission(auth_ctx.role, "manage_members")
    or has_permission(auth_ctx.role, "manage_org_settings")
    or auth_ctx.is_platform_admin
):
    nav_options.append("Organization Admin")
if has_permission(auth_ctx.role, "view_audit_logs"):
    nav_options.append("Audit Logs")

with st.sidebar:
    st.subheader("VPhishing SOC", anchor=False)
    page = st.radio(
        "Navigation",
        nav_options,
        key="nav_page",
    )
    st.divider()
    st.caption(f"Max upload: {MAX_EML_SIZE_BYTES // (1024 * 1024)} MB (.eml only)")
    st.caption("Static inspection only; raw uploads are never retained.")

active_db_key = _active_storage_key()
active_db_path = _db_path_arg(active_db_key)


# -----------------------------
# DASHBOARD PAGE
# -----------------------------
if page == "Dashboard":
    st.header("SOC investigation dashboard", anchor=False)
    all_cases = cached_list_cases(active_db_key, active_org_id, active_role_key, auth_ctx)
    if all_cases and (
        not st.session_state.get("selected_case_id")
        or not any(c["case_id"] == st.session_state.get("selected_case_id") for c in all_cases)
    ):
        st.session_state["selected_case_id"] = all_cases[0]["case_id"]

    if not all_cases:
        st.info(
            "No persisted investigations yet. Open Email Investigation to analyze an .eml file.",
            title="No cases recorded",
        )
    else:
        all_iocs = cached_list_iocs(active_db_key, active_org_id, active_role_key, auth_ctx)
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
        case_record = cached_get_case(
            selected_id, active_db_key, active_org_id, active_role_key, auth_ctx
        )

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
                if not has_permission(auth_ctx.role, "update_verdict"):
                    st.metric("Current verdict", case_record["verdict"], border=True)
                    st.info(
                        "Read-only access (viewer): analyst verdict updates are not permitted.",
                        title="View-only role",
                    )
                    if case_record.get("analyst_notes"):
                        st.caption(f"Analyst notes: {case_record['analyst_notes']}")
                else:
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
                                organization_id=active_org_id,
                                reviewer_user_id=auth_ctx.user_id,
                                auth_context=auth_ctx,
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
                                st.error("Selected case could not be found in storage.")
                        except AuthorizationError as auth_err:
                            st.error(str(auth_err), title="Access denied")
                        except Exception:
                            logger.exception("Failed updating verdict for case_id=%s", selected_id)
                            st.error(
                                "Could not save verdict due to a database error. Check server logs or contact an administrator.",
                                title="Database error",
                            )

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

            case_corr = cached_correlate_iocs(
                active_db_key, active_org_id, active_role_key, auth_ctx, case_id=selected_id
            )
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
    if not has_permission(auth_ctx.role, "investigate_email"):
        st.error("Your role does not permit email uploads or new investigations.", title="Access denied")
        st.stop()

    st.caption(
        "Workflow: Upload .eml -> Validate -> Analyze headers, URLs & attachments -> Extract IOCs -> Optional Threat Intel -> Risk score -> Save to database."
    )

    uploaded_file = st.file_uploader(
        "Upload a suspicious email (.eml, max 10 MB)",
        type=["eml"],
        key="eml_uploader",
        help="Emails are parsed in temporary isolated storage and never executed.",
    )

    org_intel_permitted = auth_ctx.allow_external_intel
    with st.container(border=True):
        if not org_intel_permitted:
            st.info(
                "External threat intelligence lookups are disabled for your organization by policy "
                "(allow_external_intel=False). Lookups to VirusTotal and URLScan.io are blocked "
                "until enabled by an Organization Administrator.",
                title="Organization external-intelligence policy",
            )
        use_apis = st.checkbox(
            "Enable passive external threat intelligence lookups (VirusTotal / URLScan.io)",
            value=False,
            disabled=not org_intel_permitted,
            key="enable_external_apis",
            help="Queries existing VirusTotal reports (hash/URL/domain) and historical URLScan records. Never uploads files.",
        )
        confirm_disclosure = True
        if use_apis and org_intel_permitted:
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
            st.caption("Offline static mode active: zero indicators leave this system.")

    can_start = uploaded_file is not None and (not (use_apis and org_intel_permitted) or confirm_disclosure)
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
                    report = run_triage_authorized(
                        str(temp_path),
                        auth_context=auth_ctx,
                        use_apis=bool(use_apis and org_intel_permitted),
                        db_path=active_db_path,
                    )

            intel_actually_used = bool(
                use_apis
                and report.get("domain_intel", {}).get("status") != "blocked_by_policy"
            )
            case_id = save_case(
                report=report,
                safe_filename=validation["safe_filename"],
                email_sha256=validation["email_sha256"],
                analyst=current_analyst,
                external_intel_enabled=intel_actually_used,
                organization_id=active_org_id,
                created_by_user_id=auth_ctx.user_id,
                auth_context=auth_ctx,
            )
            logger.info(
                "Investigation completed case_id=%s org=%s file=%s sha256=%s score=%s external_intel=%s analyst=%s",
                case_id,
                active_org_id,
                validation["safe_filename"],
                validation["email_sha256"][:16],
                report.get("risk_assessment", {}).get("risk_score"),
                intel_actually_used,
                current_analyst,
            )
            st.session_state.selected_case_id = case_id
            st.session_state["last_investigation_report"] = report
            st.cache_data.clear()
            st.success(
                f"Investigation saved under {case_id}. Review findings below or on the Dashboard."
            )
        except AuthorizationError as auth_err:
            st.error(str(auth_err), title="Access denied")
        except ValueError as val_err:
            logger.warning("Upload validation rejected file=%s reason=%s", uploaded_file.name, val_err)
            st.error(str(val_err), title="Invalid email upload")
        except Exception:
            logger.exception("Unexpected failure during investigation file=%s", uploaded_file.name)
            st.error(
                "An unexpected error occurred while analyzing the email. Check application logs for details.",
                title="Investigation failed",
            )

    last_report = st.session_state.get("last_investigation_report")
    if last_report:
        extracted_urls = last_report.get("ioc_results", {}).get("urls", [])
        if extracted_urls:
            with st.card("Optional URLScan.io private submission (explicit per-URL approval)", icon=":material/travel_explore:"):
                if not org_intel_permitted:
                    st.caption("Disabled by organization external-intelligence policy.")
                else:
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
                        try:
                            sub_res = submit_urlscan_authorized(
                                chosen_url,
                                auth_context=auth_ctx,
                                confirm_submit=True,
                                db_path=active_db_path,
                            )
                            if sub_res.get("status") == "submitted":
                                st.success(f"Submitted private scan. Result URL: {sub_res.get('result_url')}")
                            else:
                                st.warning(
                                    f"URLScan status: {sub_res.get('status')} — {sub_res.get('message') or sub_res.get('reason')}"
                                )
                        except AuthorizationError as auth_err:
                            st.error(str(auth_err), title="Access denied")


# -----------------------------
# IOC TRACKER PAGE
# -----------------------------
elif page == "IOC Tracker":
    st.header("IOC tracker & correlation", anchor=False)
    all_cases = cached_list_cases(active_db_key, active_org_id, active_role_key, auth_ctx)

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

        ioc_rows = cached_list_iocs(
            active_db_key,
            active_org_id,
            active_role_key,
            auth_ctx,
            case_filter,
            type_filter,
            rep_filter,
            search_ioc,
        )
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
                on_click=_audit_export,
                args=(auth_ctx, active_db_key, "ioc_csv_exported", "iocs", f"rows={len(df)}"),
            )

        correlations = cached_correlate_iocs(
            active_db_key, active_org_id, active_role_key, auth_ctx
        )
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
    all_cases = cached_list_cases(active_db_key, active_org_id, active_role_key, auth_ctx)

    if not all_cases:
        st.info("No investigation reports saved yet.")
    else:
        case_options = [c["case_id"] for c in all_cases]
        selected_id = st.selectbox(
            "Select case to export",
            options=case_options,
            key="report_case_select",
        )
        case_record = cached_get_case(
            selected_id, active_db_key, active_org_id, active_role_key, auth_ctx
        )
        if case_record:
            structured = build_structured_report(
                case_record,
                db_path=active_db_path,
                organization_id=active_org_id,
                auth_context=auth_ctx,
            )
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
                on_click=_audit_export,
                args=(auth_ctx, active_db_key, "report_exported", "case", case_record["case_id"]),
            )
            dl2.download_button(
                "Download raw triage payload (JSON)",
                data=json.dumps(case_record["report"], indent=4),
                file_name=f"{case_record['case_id']}_raw_report.json",
                mime="application/json",
                icon=":material/download:",
                width="stretch",
                on_click=_audit_export,
                args=(auth_ctx, active_db_key, "raw_report_exported", "case", case_record["case_id"]),
            )

            with st.expander("Preview structured SOC report"):
                st.json(structured)


# -----------------------------
# ORGANIZATION ADMINISTRATION PAGE
# -----------------------------
elif page == "Organization Admin":
    st.header("Organization administration", anchor=False)
    can_manage_org = (
        has_permission(auth_ctx.role, "manage_members")
        or has_permission(auth_ctx.role, "manage_org_settings")
    )
    if not (can_manage_org or auth_ctx.is_platform_admin):
        st.error("Administrator privileges are required.", title="Access denied")
        st.stop()

    org_record = get_organization(active_org_id, db_path=active_db_path)
    if org_record:
        with st.card("Active organization details", icon=":material/corporate_fare:"):
            c1, c2, c3 = st.columns(3)
            c1.metric("Organization", str(org_record.get("name", "")), border=True)
            c2.metric("Slug", str(org_record.get("slug", "")), border=True)
            c3.metric(
                "External Intel Policy",
                "Allowed" if org_record.get("allow_external_intel") else "Disabled",
                border=True,
            )
            st.caption(
                f"Organization ID: `{org_record['id']}` | "
                f"Auth0 Org ID: `{org_record.get('auth0_org_id') or 'Not bound'}`"
            )

        if has_permission(auth_ctx.role, "manage_org_settings"):
            with st.card("External threat intelligence policy", icon=":material/policy:"):
                with st.form("org_intel_policy_form", border=False):
                    intel_toggle = st.checkbox(
                        "Allow analysts in this organization to run VirusTotal / URLScan.io lookups",
                        value=bool(org_record.get("allow_external_intel", 0)),
                        key="org_allow_external_intel_toggle",
                    )
                    policy_saved = st.form_submit_button("Save policy", type="primary")
                if policy_saved:
                    try:
                        update_organization_settings(
                            auth_ctx,
                            allow_external_intel=intel_toggle,
                            db_path=active_db_path,
                        )
                        st.cache_data.clear()
                        st.success("Updated organization external-intelligence policy.")
                        st.rerun()
                    except (AuthorizationError, ValueError) as err:
                        st.error(str(err))

    if has_permission(auth_ctx.role, "manage_members"):
        with st.card("Organization members & roles", icon=":material/group:"):
            try:
                members = list_organization_members(auth_ctx, db_path=active_db_path)
            except AuthorizationError as err:
                st.error(str(err))
                members = []

            if members:
                mem_df = pd.DataFrame(members)[
                    ["email", "display_name", "role", "is_active", "last_login_at", "assigned_at"]
                ].rename(
                    columns={
                        "email": "Email",
                        "display_name": "Name",
                        "role": "Role",
                        "is_active": "Active",
                        "last_login_at": "Last Login (UTC)",
                        "assigned_at": "Assigned (UTC)",
                    }
                )
                st.dataframe(mem_df, hide_index=True, alt="Organization members and RBAC roles")
            else:
                st.caption("No database-backed members assigned to this organization yet.")

            with st.form("add_org_member_form", border=True):
                st.subheader("Add existing user to organization", anchor=False)
                add_email = st.text_input("User email (must have authenticated via Auth0 first)", key="add_member_email")
                add_role = st.selectbox("Organization role", options=list(VALID_ORG_ROLES), index=1, key="add_member_role")
                add_submitted = st.form_submit_button("Add member", type="primary")
            if add_submitted:
                try:
                    add_organization_member(
                        auth_ctx,
                        user_email=add_email,
                        role=add_role,
                        db_path=active_db_path,
                    )
                    st.cache_data.clear()
                    st.success(f"Added {add_email.strip().lower()} as '{add_role}'.")
                    st.rerun()
                except (AuthorizationError, ValueError) as err:
                    st.error(str(err))

            if members:
                member_labels = {
                    m["user_id"]: f"{m['email']} ({m['role']})"
                    for m in members
                }
                member_ids = list(member_labels.keys())
                with st.form("update_member_role_form", border=True):
                    st.subheader("Update member role", anchor=False)
                    upd_uid = st.selectbox(
                        "Select member",
                        options=member_ids,
                        format_func=lambda uid: member_labels.get(uid, uid),
                        key="update_member_uid",
                    )
                    upd_role = st.selectbox(
                        "New role",
                        options=list(VALID_ORG_ROLES),
                        index=1,
                        key="update_member_new_role",
                    )
                    upd_submitted = st.form_submit_button("Update role")
                if upd_submitted:
                    try:
                        update_organization_member_role(
                            auth_ctx,
                            target_user_id=upd_uid,
                            new_role=upd_role,
                            db_path=active_db_path,
                        )
                        st.cache_data.clear()
                        st.success("Member role updated.")
                        st.rerun()
                    except (AuthorizationError, ValueError) as err:
                        st.error(str(err))

                with st.form("remove_member_form", border=True):
                    st.subheader("Remove organization membership", anchor=False)
                    rem_uid = st.selectbox(
                        "Member to remove",
                        options=member_ids,
                        format_func=lambda uid: member_labels.get(uid, uid),
                        key="member_to_remove_select",
                    )
                    confirm_rem = st.checkbox(
                        "I confirm removing this user's membership from the active organization",
                        value=False,
                        key="confirm_remove_member",
                    )
                    rem_submitted = st.form_submit_button("Remove membership")
                if rem_submitted:
                    if not confirm_rem:
                        st.warning("Confirm removal before deleting a membership.")
                    else:
                        try:
                            removed = remove_organization_member(
                                auth_ctx,
                                target_user_id=rem_uid,
                                db_path=active_db_path,
                            )
                            if removed:
                                st.cache_data.clear()
                                st.success("Membership removed.")
                                st.rerun()
                            else:
                                st.warning("Membership was not found.")
                        except (AuthorizationError, ValueError) as err:
                            st.error(str(err))

    if auth_ctx.is_platform_admin:
        with st.card("Platform administration (organizations)", icon=":material/admin_panel_settings:"):
            orgs = list_organizations_as_platform_admin(auth_ctx, db_path=active_db_path)
            if orgs:
                st.dataframe(
                    pd.DataFrame(orgs)[["id", "slug", "name", "auth0_org_id", "allow_external_intel", "is_active"]],
                    hide_index=True,
                    alt="Registered tenant organizations",
                )
            with st.form("create_org_platform_form", border=True):
                st.subheader("Create tenant organization", anchor=False)
                new_org_name = st.text_input("Organization name", key="plat_org_name")
                new_org_slug = st.text_input("Organization slug", key="plat_org_slug")
                new_auth0_id = st.text_input("Auth0 Organization ID (optional)", key="plat_org_auth0")
                new_org_intel = st.checkbox("Allow external intel lookups", value=False, key="plat_org_intel")
                create_org_btn = st.form_submit_button("Create organization", type="primary")
            if create_org_btn:
                try:
                    created = create_organization_as_platform_admin(
                        auth_ctx,
                        name=new_org_name,
                        slug=new_org_slug,
                        auth0_org_id=new_auth0_id or None,
                        allow_external_intel=new_org_intel,
                        db_path=active_db_path,
                    )
                    st.cache_data.clear()
                    st.success(f"Created organization {created['name']} ({created['id']}).")
                    st.rerun()
                except (AuthorizationError, ValueError) as err:
                    st.error(str(err))


# -----------------------------
# AUDIT LOGS PAGE
# -----------------------------
elif page == "Audit Logs":
    st.header("Organization audit logs", anchor=False)
    if not has_permission(auth_ctx.role, "view_audit_logs"):
        st.error("Administrator privileges are required to view audit logs.", title="Access denied")
        st.stop()

    try:
        raw_logs = list_audit_logs_authorized(auth_ctx, limit=300, db_path=active_db_path)
    except AuthorizationError as err:
        st.error(str(err), title="Access denied")
        raw_logs = []

    if not raw_logs:
        st.info("No audit events recorded for this organization yet.")
    else:
        actions = ["All actions"] + sorted({row["action"] for row in raw_logs if row.get("action")})
        c1, c2 = st.columns(2)
        action_flt = c1.selectbox("Filter action", options=actions, key="audit_action_filter")
        outcome_flt = c2.selectbox(
            "Filter outcome",
            options=["All outcomes", "success", "denied"],
            key="audit_outcome_filter",
        )
        filtered_logs = [
            row
            for row in raw_logs
            if (action_flt == "All actions" or row["action"] == action_flt)
            and (outcome_flt == "All outcomes" or row["outcome"] == outcome_flt)
        ]
        if not filtered_logs:
            st.info("No audit events match the selected filters.")
        else:
            audit_df = pd.DataFrame(
                [
                    {
                        "Timestamp (UTC)": r["created_at"],
                        "Actor": r["actor_email"],
                        "Action": r["action"],
                        "Resource Type": r["resource_type"],
                        "Resource ID": r["resource_id"],
                        "Outcome": r["outcome"],
                        "Details": json.dumps(r.get("details") or {}),
                    }
                    for r in filtered_logs
                ]
            )
            st.dataframe(
                audit_df,
                hide_index=True,
                alt="Read-only organization-scoped security audit logs",
            )
            st.caption("Audit logs are append-only and strictly scoped to the active organization.")

# -----------------------------
# FOOTER
# -----------------------------
st.divider()
st.caption("VPhishing | Defensive SOC Email Triage & Threat Intelligence Platform")
