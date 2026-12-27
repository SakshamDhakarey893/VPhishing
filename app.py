"""VPhishing Streamlit SOC Dashboard."""

from __future__ import annotations

import html
import sys
import tempfile
import time
from datetime import datetime, timezone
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
    VALID_CASE_STATUSES,
    VALID_DATE_RANGES,
    VALID_ORG_ROLES,
    VALID_TIMEZONES,
    VALID_VERDICTS,
    add_organization_member,
    build_structured_report,
    correlate_iocs,
    create_organization_as_platform_admin,
    create_organization_invitation,
    get_case,
    get_logger,
    get_org_analyst_activity,
    get_organization,
    get_platform_organizations_overview,
    get_user_preferences,
    init_case_db,
    is_postgres_required,
    is_production_environment,
    list_all_iocs,
    list_audit_logs_authorized,
    list_cases,
    list_organization_invitations,
    list_organization_members,
    list_organizations_as_platform_admin,
    list_unassigned_users_as_platform_admin,
    record_audit_event,
    reject_unassigned_user_as_platform_admin,
    remove_organization_member,
    resolve_database_url,
    resolve_db_path,
    revoke_organization_invitation,
    sanitize_csv_cell,
    save_case,
    update_case_verdict,
    update_case_workflow,
    update_organization_as_platform_admin,
    update_organization_member_role,
    update_organization_settings,
    update_user_preferences,
    validate_uploaded_eml,
)
from src.email_triage import run_triage_authorized, submit_urlscan_authorized  # noqa: E402
from src.migrations import verify_postgres_connection_and_schema  # noqa: E402
from src.url_analyzer import defang_url  # noqa: E402

logger = get_logger()
# Only initialize local SQLite schema automatically in local development mode;
# production PostgreSQL requires explicit 'python -m src.migrations migrate'.
if not is_production_environment() and not resolve_database_url():
    init_case_db()

_ICON_PATH = PROJECT_ROOT / "static" / "images" / "vphishing_icon.png"
st.set_page_config(
    page_title="VPhishing | Email Security",
    page_icon=str(_ICON_PATH) if _ICON_PATH.exists() else ":material/shield:",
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
        "active_view",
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


def _get_brand_logo_paths() -> tuple[Path, Path]:
    """Return existing (full_logo_path, icon_path) matched to the active theme."""
    logo_dir = PROJECT_ROOT / "static" / "images"
    try:
        is_light = st.context.theme.type == "light"
    except Exception:
        is_light = False
    full_logo = logo_dir / ("vphishing_logo_light.png" if is_light else "vphishing_logo.png")
    return full_logo, logo_dir / "vphishing_icon.png"


def _classify_auth_error(error_message: str) -> tuple[str, str, bool]:
    """Map Auth0/OIDC error text to (title, user_guidance, show_reauth_button)."""
    low = (error_message or "").lower()
    if "expired" in low:
        return (
            "Session expired",
            "Your authentication session has timed out. Sign in again with Auth0 to continue.",
            True,
        )
    if "membership" in low or "allowlist" in low or "no active" in low:
        return (
            "Organization access required",
            "Share the signed-in email below with your Organization Administrator to request access to a VPhishing workspace.",
            False,
        )
    if "verified" in low:
        return (
            "Email verification required",
            "Verify your email address with your identity provider, then sign out and sign back in.",
            False,
        )
    if "different auth0" in low or "subject" in low or "issuer" in low or "audience" in low:
        return (
            "Authentication verification failed",
            "Your identity claim could not be matched safely. Contact your administrator if this persists.",
            False,
        )
    return (
        "Authentication error",
        "We could not complete sign-in. Please retry or contact your organization administrator.",
        True,
    )


def _enforce_access_control() -> AuthContext:
    """Enforce mandatory Auth0/OIDC, PostgreSQL readiness, and server-derived tenancy."""
    production = is_production_environment()
    auth_cfg = _get_auth_secrets()
    oidc_ready, provider_name = detect_oidc_provider(auth_cfg)
    full_logo_path, icon_logo_path = _get_brand_logo_paths()

    if production and not oidc_ready:
        logger.error("Production startup blocked: OIDC authentication is not configured.")
        _, mid, _ = st.columns([0.8, 3, 0.8])
        with mid:
            st.space("large")
            if full_logo_path.exists():
                st.image(str(full_logo_path), width=240, alt="VPhishing logo")
            with st.card("Authentication configuration required", icon=":material/settings:"):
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
            _, mid, _ = st.columns([0.8, 3, 0.8])
            with mid:
                st.space("large")
                if full_logo_path.exists():
                    st.image(str(full_logo_path), width=240, alt="VPhishing logo")
                with st.card("Database configuration required", icon=":material/database:"):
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
            _, mid, _ = st.columns([0.8, 3, 0.8])
            with mid:
                st.space("large")
                if full_logo_path.exists():
                    st.image(str(full_logo_path), width=240, alt="VPhishing logo")
                with st.card("Database not ready", icon=":material/database:"):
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
            st.space("large")
            _, shell, _ = st.columns([0.35, 5.3, 0.35])
            with shell:
                brand_col, auth_col = st.columns([1.3, 1.0], gap="large", vertical_alignment="center")
                with brand_col:
                    if full_logo_path.exists():
                        st.image(str(full_logo_path), width=280, alt="VPhishing logo")
                    st.title("VPhishing", anchor=False)
                    st.subheader("Security Operations & Phishing Investigation Platform", anchor=False)
                    st.markdown(
                        "Investigate suspicious `.eml` emails safely with automated header verification, "
                        "defanged URL inspection, static attachment hashing, optional threat intelligence "
                        "enrichment, and tenant-isolated IOC correlation."
                    )
                    st.markdown(
                        ":blue-badge[:material/verified_user: Header Auth] &nbsp; "
                        ":blue-badge[:material/link: Defanged URLs] &nbsp; "
                        ":blue-badge[:material/fingerprint: Static Hashing] &nbsp; "
                        ":blue-badge[:material/hub: IOC Correlation]"
                    )
                    st.space("small")
                    g1, g2, g3 = st.columns(3)
                    with g1.container(border=True):
                        st.markdown("**:material/shield_lock: Static only**")
                        st.caption("Attachments are never executed.")
                    with g2.container(border=True):
                        st.markdown("**:material/corporate_fare: Multi-tenant**")
                        st.caption("Strict org-level isolation.")
                    with g3.container(border=True):
                        st.markdown("**:material/receipt_long: Audited**")
                        st.caption("Immutable RBAC event trail.")

                with auth_col:
                    with st.card("Sign in to workspace", icon=":material/lock:"):
                        if icon_logo_path.exists():
                            st.image(str(icon_logo_path), width=48, alt="VPhishing shield icon")
                        st.markdown("### Welcome back")
                        st.markdown(
                            "Sign in with your verified Auth0 account to access your organization's "
                            "phishing triage dashboard."
                        )
                        st.markdown(":green-badge[:material/verified_user: Auth0 OIDC ready]")
                        st.space("small")
                        if st.button(
                            "Continue with Auth0",
                            type="primary",
                            icon=":material/login:",
                            width="stretch",
                            key="auth0_login_btn",
                        ):
                            try:
                                if provider_name:
                                    st.login(provider_name)
                                else:
                                    st.login()
                            except Exception:
                                logger.exception("Auth0 login initiation failed.")
                                st.error(
                                    "Unable to reach the identity provider right now. Check your network "
                                    "connection and try again.",
                                    title="Sign-in unavailable",
                                )
                        st.caption(
                            "Passwords are never stored in VPhishing. Access and role permissions are "
                            "enforced server-side after Auth0 verification."
                        )
            st.stop()

        requested_org = st.session_state.get("org_switcher_choice")
        auth_ctx, auth_error = resolve_oidc_auth_context(
            user_info=st.user,
            auth_secrets=auth_cfg,
            requested_organization_id=requested_org,
        )
        if auth_ctx is None:
            principal_email = str(getattr(st.user, "email", "") or "").strip()
            logger.warning(
                "Access denied for authenticated principal user=%s reason=%s",
                principal_email or "unknown",
                auth_error,
            )
            err_title, err_guidance, allow_reauth = _classify_auth_error(auth_error)
            _, mid, _ = st.columns([1, 2.4, 1])
            with mid:
                st.space("large")
                if full_logo_path.exists():
                    st.image(str(full_logo_path), width=220, alt="VPhishing logo")
                with st.card(err_title, icon=":material/lock:"):
                    st.error(auth_error, title=err_title)
                    st.caption(err_guidance)
                    if principal_email:
                        st.markdown("**Signed-in email address**")
                        st.code(principal_email, language=None)
                    if allow_reauth:
                        b1, b2 = st.columns(2)
                        if b1.button(
                            "Continue with Auth0",
                            type="primary",
                            icon=":material/login:",
                            width="stretch",
                            key="auth0_reauth_btn",
                        ):
                            _clear_tenant_session_state(clear_auth_tracking=True)
                            try:
                                if provider_name:
                                    st.login(provider_name)
                                else:
                                    st.login()
                            except Exception:
                                logger.exception("Auth0 re-authentication failed.")
                                st.error(
                                    "Could not contact Auth0. Please try again shortly.",
                                    title="Sign-in unavailable",
                                )
                        if b2.button("Sign out", icon=":material/logout:", width="stretch", key="auth_denied_logout_btn"):
                            _clear_tenant_session_state(clear_auth_tracking=True)
                            st.logout()
                    else:
                        if st.button("Sign out", icon=":material/logout:", width="stretch", key="auth_denied_logout_btn"):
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
        return auth_ctx

    # Local workstation development mode only (unreachable in production)
    st.session_state.setdefault("analyst_handle", "local-analyst")
    handle = str(st.session_state.get("analyst_handle") or "local-analyst")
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


@st.cache_data(ttl=60, show_spinner=False)
def cached_pending_user_count(
    storage_key: str,
    role_key: str,
    _auth_ctx: AuthContext,
) -> int:
    del role_key
    if not _auth_ctx.is_platform_admin:
        return 0
    try:
        return len(
            list_unassigned_users_as_platform_admin(
                _auth_ctx, db_path=_db_path_arg(storage_key)
            )
        )
    except Exception:
        return 0


_VERDICT_COLORS: dict[str, str] = {
    "Benign": "#22C55E",
    "Suspicious": "#F59E0B",
    "Malicious": "#EF4444",
    "Inconclusive": "#38BDF8",
    "Pending analyst review": "#64748B",
}
_PRIORITY_COLORS: dict[str, str] = {
    "LOW": "#22C55E",
    "MEDIUM": "#F59E0B",
    "HIGH": "#F97316",
    "CRITICAL": "#EF4444",
}
_REPUTATION_COLORS: dict[str, str] = {
    "malicious": "#EF4444",
    "suspicious": "#F59E0B",
    "clean": "#22C55E",
    "unknown": "#64748B",
}
_AUDIT_CATEGORY_COLORS: dict[str, str] = {
    "Login": "#38BDF8",
    "Case activity": "#22C55E",
    "Admin change": "#F59E0B",
    "Unauthorized / Denied": "#EF4444",
    "Other": "#64748B",
}


def _verdict_badge_md(verdict: str) -> str:
    """Return a color-plus-text Streamlit badge for a case verdict."""
    if verdict == "Benign":
        return ":green-badge[:material/verified_user: Benign]"
    if verdict == "Suspicious":
        return ":orange-badge[:material/warning: Suspicious]"
    if verdict == "Malicious":
        return ":red-badge[:material/dangerous: Malicious]"
    if verdict == "Inconclusive":
        return ":blue-badge[:material/help: Inconclusive]"
    return f":gray-badge[:material/schedule: {verdict or 'Pending analyst review'}]"


def _priority_badge_md(priority: str) -> str:
    """Return a color-plus-text Streamlit badge for a risk priority level."""
    norm = (priority or "LOW").upper()
    if norm == "CRITICAL":
        return ":red-badge[:material/local_fire_department: CRITICAL]"
    if norm == "HIGH":
        return ":orange-badge[:material/priority_high: HIGH]"
    if norm == "MEDIUM":
        return ":yellow-badge[:material/info: MEDIUM]"
    return ":green-badge[:material/check_circle: LOW]"


def _auth_badge_md(label: str, values: Any) -> str:
    """Format SPF/DKIM/DMARC authentication results as accessible status chips."""
    vals = [str(v).strip().lower() for v in (values or []) if str(v).strip()]
    if not vals or vals == ["none"]:
        return f":gray-badge[{label}: NONE]"
    if any(v in {"fail", "softfail", "permerror", "temperror"} for v in vals):
        return f":red-badge[:material/close: {label}: {', '.join(v.upper() for v in vals)}]"
    if all(v == "pass" for v in vals):
        return f":green-badge[:material/check: {label}: PASS]"
    return f":orange-badge[:material/warning: {label}: {', '.join(v.upper() for v in vals)}]"


def _defang_ioc(ioc_type: str, value: str) -> str:
    """Return a safely defanged representation of an indicator for ticketing/export."""
    text = (value or "").strip()
    if ioc_type == "urls":
        return defang_url(text)
    if ioc_type in {"domains", "ip_addresses"}:
        return text.replace(".", "[.]")
    if ioc_type == "email_addresses":
        return text.replace("@", "[@]").replace(".", "[.]")
    return text


def _set_selected_case(case_id: str) -> None:
    st.session_state["selected_case_id"] = case_id


def _navigate_to_case(case_id: str) -> None:
    st.session_state["selected_case_id"] = case_id
    st.session_state["nav_page"] = "Dashboard"
    st.session_state.pop("active_view", None)


def _navigate_to_page(target_page: str) -> None:
    st.session_state["nav_page"] = target_page
    st.session_state.pop("active_view", None)


def _clear_active_view() -> None:
    st.session_state.pop("active_view", None)


def _open_profile_view() -> None:
    st.session_state["active_view"] = "Profile"


def _extract_initials(display_name: str, email: str) -> str:
    """Return 1-2 uppercase initials from a user display name or email."""
    source = (display_name or email or "U").strip()
    if "@" in source:
        source = source.split("@", 1)[0].replace(".", " ").replace("_", " ").replace("-", " ")
    parts = [p for p in source.split() if p]
    if not parts:
        return "U"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def _format_file_size(num_bytes: int | float | None) -> str:
    """Format byte counts cleanly for upload readouts and attachment tables."""
    size = max(int(num_bytes or 0), 0)
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"


def _format_vt_summary(vt_result: dict[str, Any] | None) -> str:
    """Summarize VirusTotal status and detection counts without fabricating values."""
    if not vt_result:
        return "not_requested"
    status = str(vt_result.get("status") or "not_requested")
    if status != "success":
        return status
    stats = vt_result.get("analysis_stats") or {}
    mal = int(stats.get("malicious", 0) or 0)
    susp = int(stats.get("suspicious", 0) or 0)
    harm = int(stats.get("harmless", 0) or 0)
    undet = int(stats.get("undetected", 0) or 0)
    return f"mal={mal}, susp={susp}, clean={harm}, undet={undet}"


def _format_urlscan_summary(us_result: dict[str, Any] | None) -> str:
    """Summarize passive URLScan historical search results without fabricating values."""
    if not us_result:
        return "not_requested"
    status = str(us_result.get("status") or "not_requested")
    if status != "success":
        return status
    total = int(us_result.get("total_results", 0) or 0)
    hits = int(us_result.get("malicious_hits", 0) or 0)
    return f"{total} scans ({hits} malicious)"


def _reset_email_investigation() -> None:
    """Clear current investigation draft state to start a fresh email analysis."""
    st.session_state.pop("last_investigation_report", None)
    st.session_state.pop("last_investigation_file_meta", None)
    st.session_state["enable_external_apis"] = False
    st.session_state["confirm_external_disclosure"] = False
    st.session_state["confirm_single_urlscan_submit"] = False
    st.session_state["eml_uploader_nonce"] = int(st.session_state.get("eml_uploader_nonce", 0)) + 1


def _derive_recommended_actions(
    headers: dict[str, Any],
    url_items: list[dict[str, Any]],
    attachments: list[dict[str, Any]],
    domain_intel: dict[str, Any],
    risk_score: int,
    org_intel_permitted: bool,
) -> list[str]:
    """Build transparent, rule-based recommended analyst follow-ups from real findings."""
    actions: list[str] = []
    auth = headers.get("authentication") or {}
    from_dom = (headers.get("from_domain") or "").strip().lower()
    rp_dom = (headers.get("return_path_domain") or "").strip().lower()

    if any("fail" in [str(x).lower() for x in (auth.get(m) or [])] for m in ("spf", "dkim", "dmarc")):
        actions.append("Verify sender legitimacy via an out-of-band channel; one or more email authentication checks failed.")
    if from_dom and rp_dom and from_dom != rp_dom:
        actions.append("Confirm whether the From vs Return-Path domain mismatch belongs to an authorized bulk mailer or ESP.")
    if any((u.get("static_analysis") or {}).get("findings") for u in url_items):
        actions.append("Inspect flagged defanged URLs in a safe browser sandbox or approved URL scanner; never click directly.")
    if any(
        int(((u.get("virustotal") or {}).get("analysis_stats") or {}).get("malicious", 0) or 0) > 0
        for u in url_items
    ):
        actions.append("Check proxy/DNS logs for clicks to VirusTotal-flagged URLs and consider temporary blocking pending review.")
    if any(
        any(
            k in f.lower()
            for k in ("mismatch", "double", "multiple filename", "executable")
            for f in (a.get("findings") or [])
        )
        for a in attachments
    ):
        actions.append("Quarantine suspicious attachments and analyze hashes in an isolated sandbox before allowing delivery.")
    if (domain_intel.get("status") in {"not_requested", "skipped"}) and (risk_score >= 20 or url_items or attachments):
        if org_intel_permitted:
            actions.append("Re-run passive threat intelligence (or check IOCs externally) if indicator disclosure is approved.")
        else:
            actions.append("External threat intelligence is disabled by org policy; corroborate high-risk IOCs via internal telemetry.")
    if risk_score >= 50:
        actions.append("Prioritize manual analyst review, correlate IOCs across cases in IOC Tracker, and record a formal verdict.")
    if not actions:
        actions.append("No high-risk signals detected automatically; verify message context and record a final analyst verdict.")
    return actions


def _role_badge_md(role: str, is_platform_admin: bool = False) -> str:
    """Return a clean color-coded role pill badge."""
    if is_platform_admin:
        return ":violet-badge[:material/admin_panel_settings: platform_admin]"
    if role == "organization_admin":
        return ":blue-badge[:material/manage_accounts: organization_admin]"
    if role == "analyst":
        return ":green-badge[:material/shield_person: analyst]"
    return ":gray-badge[:material/visibility: viewer]"


def _build_markdown_report(case_record: dict[str, Any], structured: dict[str, Any]) -> str:
    """Generate a clean Markdown incident report suitable for tickets or portfolio review."""
    report = case_record.get("report", {})
    headers = report.get("header_analysis", {})
    auth = headers.get("authentication", {})
    urls = report.get("url_analysis", [])
    atts = report.get("attachment_analysis", {}).get("attachments", [])
    reasons = report.get("risk_assessment", {}).get("reasons", [])

    lines = [
        f"# VPhishing Investigation Report — {case_record['case_id']}",
        "",
        "## Summary",
        f"- **Case ID:** `{case_record['case_id']}`",
        f"- **Email File:** `{case_record['filename']}`",
        f"- **Email SHA-256:** `{case_record['email_sha256']}`",
        f"- **Created (UTC):** {case_record['created_at']}",
        f"- **Analyst:** {case_record['analyst']}",
        f"- **Sender:** `{structured.get('email_sender', 'N/A')}`",
        f"- **Risk Score:** **{structured.get('risk_score', 0)}/100 ({structured.get('priority', 'LOW')})**",
        f"- **Analyst Verdict:** **{structured.get('analyst_verdict', 'Pending analyst review')}**",
        f"- **External Intel:** {'Enabled' if case_record.get('external_intel_enabled') else 'Offline static mode'}",
        "",
        "## Header Authentication",
        f"- **From Domain:** `{headers.get('from_domain') or 'N/A'}`",
        f"- **Return-Path Domain:** `{headers.get('return_path_domain') or 'N/A'}`",
        f"- **SPF:** {', '.join(auth.get('spf') or ['none'])}",
        f"- **DKIM:** {', '.join(auth.get('dkim') or ['none'])}",
        f"- **DMARC:** {', '.join(auth.get('dmarc') or ['none'])}",
        f"- **Message-ID:** `{headers.get('message_id') or 'N/A'}`",
        "",
        "## Automated Risk Indicators",
    ]
    if reasons:
        lines.extend(f"- {r}" for r in reasons)
    else:
        lines.append("- No configured risk indicators detected.")

    lines.extend(["", "## Defanged URL Analysis"])
    if urls:
        lines.append("| Defanged URL | Domain | Findings | VT Status |")
        lines.append("| --- | --- | --- | --- |")
        for u in urls:
            sa = u.get("static_analysis", {})
            findings = ", ".join(sa.get("findings", [])) or "None"
            vt_status = u.get("virustotal", {}).get("status", "not_requested")
            lines.append(
                f"| `{sa.get('defanged_url', '')}` | `{sa.get('registered_domain', '')}` | {findings} | {vt_status} |"
            )
    else:
        lines.append("No URLs extracted.")

    lines.extend(["", "## Attachment Static Analysis"])
    if atts:
        lines.append("| Filename | Type | Size (bytes) | SHA-256 | VT Status |")
        lines.append("| --- | --- | ---: | --- | --- |")
        for a in atts:
            lines.append(
                f"| `{a.get('filename', '')}` | {a.get('actual_file_type', '')} | "
                f"{int(a.get('size_bytes', 0) or 0)} | `{a.get('sha256', '')}` | "
                f"{a.get('virustotal', {}).get('status', 'not_requested')} |"
            )
    else:
        lines.append("No attachments present.")

    notes = (case_record.get("analyst_notes") or "").strip()
    lines.extend(["", "## Analyst Notes", notes if notes else "No analyst notes recorded."])
    lines.extend(
        [
            "",
            "---",
            "*Generated by VPhishing. Risk scores are supporting triage signals; final verdict belongs to the analyst.*",
        ]
    )
    return "\n".join(lines) + "\n"


def _build_printable_html_report(case_record: dict[str, Any], structured: dict[str, Any]) -> str:
    """Generate a self-contained, fully HTML-escaped printable incident report."""
    esc = html.escape
    report = case_record.get("report", {})
    headers = report.get("header_analysis", {})
    auth = headers.get("authentication", {})
    urls = report.get("url_analysis", [])
    atts = report.get("attachment_analysis", {}).get("attachments", [])
    reasons = report.get("risk_assessment", {}).get("reasons", [])

    reason_items = (
        "".join(f"<li>{esc(str(r))}</li>" for r in reasons)
        if reasons
        else "<li>No configured risk indicators detected.</li>"
    )
    url_rows = (
        "".join(
            f"<tr><td><code>{esc(str(u.get('static_analysis', {}).get('defanged_url', '')))}</code></td>"
            f"<td>{esc(str(u.get('static_analysis', {}).get('registered_domain', '')))}</td>"
            f"<td>{esc(', '.join(u.get('static_analysis', {}).get('findings', [])) or 'None')}</td>"
            f"<td>{esc(str(u.get('virustotal', {}).get('status', 'not_requested')))}</td></tr>"
            for u in urls
        )
        if urls
        else "<tr><td colspan='4'>No URLs extracted.</td></tr>"
    )
    att_rows = (
        "".join(
            f"<tr><td>{esc(str(a.get('filename', '')))}</td>"
            f"<td>{esc(str(a.get('actual_file_type', '')))}</td>"
            f"<td>{int(a.get('size_bytes', 0) or 0)}</td>"
            f"<td><code>{esc(str(a.get('sha256', '')))}</code></td>"
            f"<td>{esc(str(a.get('virustotal', {}).get('status', 'not_requested')))}</td></tr>"
            for a in atts
        )
        if atts
        else "<tr><td colspan='5'>No attachments present.</td></tr>"
    )
    notes_text = esc((case_record.get("analyst_notes") or "").strip() or "No analyst notes recorded.")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>VPhishing Report — {esc(str(case_record['case_id']))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #f8fafc; }}
  .sheet {{ max-width: 920px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; overflow: hidden; }}
  .hero {{ background: #0f172a; color: #f8fafc; padding: 20px 28px; }}
  .hero h1 {{ margin: 0 0 6px 0; font-size: 22px; }}
  .hero p {{ margin: 0; color: #94a3b8; font-size: 13px; }}
  .section {{ padding: 18px 28px; border-top: 1px solid #e2e8f0; }}
  h2 {{ margin: 0 0 12px 0; font-size: 15px; color: #0f172a; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border: 1px solid #e2e8f0; word-break: break-word; }}
  th {{ background: #f1f5f9; color: #334155; }}
  code {{ font-family: Consolas, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; background: #0284c7; color: #fff; margin-right: 6px; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .sheet {{ border: none; }} }}
</style>
</head>
<body>
<div class="sheet">
  <div class="hero">
    <h1>VPhishing Investigation Report</h1>
    <p>Case {esc(str(case_record['case_id']))} &middot; Created {esc(str(case_record['created_at']))} &middot; Analyst: {esc(str(case_record['analyst']))}</p>
  </div>
  <div class="section">
    <span class="badge">Score: {int(structured.get('risk_score', 0))}/100 ({esc(str(structured.get('priority', 'LOW')))})</span>
    <span class="badge">Verdict: {esc(str(structured.get('analyst_verdict', 'Pending analyst review')))}</span>
    <table style="margin-top: 12px;">
      <tr><th>Email File</th><td>{esc(str(case_record['filename']))}</td><th>Email SHA-256</th><td><code>{esc(str(case_record['email_sha256']))}</code></td></tr>
      <tr><th>Sender</th><td><code>{esc(str(structured.get('email_sender', 'N/A')))}</code></td><th>Return-Path Domain</th><td><code>{esc(str(headers.get('return_path_domain') or 'N/A'))}</code></td></tr>
      <tr><th>SPF / DKIM / DMARC</th><td colspan="3">SPF: {esc(', '.join(auth.get('spf') or ['none']))} &middot; DKIM: {esc(', '.join(auth.get('dkim') or ['none']))} &middot; DMARC: {esc(', '.join(auth.get('dmarc') or ['none']))}</td></tr>
    </table>
  </div>
  <div class="section">
    <h2>Automated Risk Indicators</h2>
    <ul>{reason_items}</ul>
  </div>
  <div class="section">
    <h2>Defanged URL Analysis</h2>
    <table><thead><tr><th>Defanged URL</th><th>Domain</th><th>Findings</th><th>VT Status</th></tr></thead><tbody>{url_rows}</tbody></table>
  </div>
  <div class="section">
    <h2>Attachment Static Analysis</h2>
    <table><thead><tr><th>Filename</th><th>Type</th><th>Size (bytes)</th><th>SHA-256</th><th>VT Status</th></tr></thead><tbody>{att_rows}</tbody></table>
  </div>
  <div class="section">
    <h2>Analyst Notes</h2>
    <p style="font-size: 13px; white-space: pre-wrap;">{notes_text}</p>
  </div>
</div>
</body>
</html>
"""


def _render_donut_chart(
    df: pd.DataFrame,
    category_col: str,
    title: str,
    icon: str,
    alt: str,
    color_map: dict[str, str],
) -> None:
    """Render a semantically colored ECharts donut chart inside a titled card."""
    with st.card(title, icon=icon):
        if df.empty:
            st.caption("No data available yet.")
        else:
            palette = [color_map.get(str(v), "#38BDF8") for v in df[category_col]]
            st.echarts_chart(
                {
                    "color": palette,
                    "tooltip": {"trigger": "item", "formatter": "{b}: {c} ({d}%)"},
                    "legend": {"bottom": 0, "type": "scroll"},
                    "dataset": {"source": df},
                    "series": [
                        {
                            "type": "pie",
                            "radius": ["46%", "74%"],
                            "center": ["50%", "44%"],
                            "avoidLabelOverlap": True,
                            "itemStyle": {"borderRadius": 6},
                            "label": {"show": False},
                        }
                    ],
                },
                height=230,
                alt=alt,
            )


def _render_priority_bar_chart(df: pd.DataFrame, title: str, icon: str, alt: str) -> None:
    """Render a semantically colored horizontal bar chart for risk priorities."""
    with st.card(title, icon=icon):
        if df.empty:
            st.caption("No data available yet.")
        else:
            palette = [_PRIORITY_COLORS.get(str(v), "#38BDF8") for v in df["Priority"]]
            st.echarts_chart(
                {
                    "color": palette,
                    "tooltip": {"trigger": "axis"},
                    "grid": {"left": "4%", "right": "8%", "top": 12, "bottom": 18, "containLabel": True},
                    "dataset": {"source": df},
                    "xAxis": {"type": "value", "minInterval": 1},
                    "yAxis": {"type": "category"},
                    "series": [
                        {
                            "type": "bar",
                            "colorBy": "data",
                            "barMaxWidth": 26,
                            "encode": {"x": "Count", "y": "Priority"},
                        }
                    ],
                },
                height=230,
                alt=alt,
            )


def _render_trend_chart(df: pd.DataFrame, title: str, icon: str, alt: str) -> None:
    """Render an area trend chart for investigations over time."""
    with st.card(title, icon=icon):
        if df.empty:
            st.caption("No data available yet.")
        else:
            st.echarts_chart(
                {
                    "tooltip": {"trigger": "axis"},
                    "grid": {"left": "4%", "right": "6%", "top": 16, "bottom": 24, "containLabel": True},
                    "dataset": {"source": df},
                    "xAxis": {"type": "category", "boundaryGap": False},
                    "yAxis": {"type": "value", "minInterval": 1},
                    "series": [
                        {
                            "type": "line",
                            "smooth": True,
                            "symbolSize": 7,
                            "areaStyle": {"opacity": 0.22},
                            "encode": {"x": "Date", "y": "Cases"},
                        }
                    ],
                },
                height=230,
                alt=alt,
            )


def _render_bar_chart(
    df: pd.DataFrame,
    title: str,
    icon: str,
    alt: str,
    color_map: dict[str, str] | None = None,
    category_col: str | None = None,
) -> None:
    """Render an ECharts bar chart inside a titled card with optional semantic colors."""
    with st.card(title, icon=icon):
        if df.empty:
            st.caption("No data available yet.")
        else:
            option: dict[str, Any] = {
                "tooltip": {"trigger": "axis"},
                "grid": {"left": "4%", "right": "6%", "top": 14, "bottom": 24, "containLabel": True},
                "dataset": {"source": df},
                "xAxis": {"type": "category"},
                "yAxis": {"type": "value", "minInterval": 1},
                "series": [{"type": "bar", "colorBy": "data", "barMaxWidth": 34}],
            }
            if color_map and category_col and category_col in df.columns:
                option["color"] = [color_map.get(str(v).lower(), "#38BDF8") for v in df[category_col]]
            st.echarts_chart(option, height=230, alt=alt)


def _select_recent_case_from_table(case_ids: list[str]) -> None:
    """Handle ButtonColumn click on Recent Investigations to focus that case."""
    click = st.session_state.get("recent_inv_action")
    if click is None:
        return
    row_idx = getattr(click, "row", None)
    if row_idx is None and isinstance(click, dict):
        row_idx = click.get("row")
    if isinstance(row_idx, int) and 0 <= row_idx < len(case_ids):
        st.session_state["selected_case_id"] = case_ids[row_idx]


def _select_cm_case_from_table(case_ids: list[str]) -> None:
    """Handle ButtonColumn click on the Case Management table to focus that case."""
    click = st.session_state.get("cm_table_action")
    if click is None:
        return
    row_idx = getattr(click, "row", None)
    if row_idx is None and isinstance(click, dict):
        row_idx = click.get("row")
    if isinstance(row_idx, int) and 0 <= row_idx < len(case_ids):
        st.session_state["selected_case_id"] = case_ids[row_idx]


def _reset_cm_filters() -> None:
    """Reset all Case Management search, filter, sort, and pagination controls."""
    st.session_state["flt_triage_preset"] = "All"
    st.session_state["flt_case_id"] = ""
    st.session_state["flt_sender"] = ""
    st.session_state["flt_verdict"] = "All"
    st.session_state["flt_priority"] = "All"
    st.session_state["flt_status"] = "All"
    st.session_state["flt_date"] = "All dates"
    st.session_state["flt_sort"] = "Newest first"
    st.session_state["cm_page_num"] = 1


def _case_status_label(verdict: str, case_status: str | None = None) -> str:
    """Return persisted case workflow status, falling back cleanly for legacy rows."""
    cleaned = (case_status or "").strip()
    if cleaned in VALID_CASE_STATUSES:
        return cleaned
    return "Open" if verdict == "Pending analyst review" else "Closed"


def _ioc_type_meta(ioc_type: str) -> tuple[str, str]:
    """Return (display label, Material icon) for a persisted IOC type."""
    mapping = {
        "ip_addresses": ("IP Address", ":material/router:"),
        "domains": ("Domain", ":material/domain:"),
        "urls": ("URL", ":material/link:"),
        "sha256_hashes": ("File Hash", ":material/tag:"),
        "email_addresses": ("Email", ":material/mail:"),
    }
    return mapping.get(ioc_type, (ioc_type or "Unknown", ":material/fingerprint:"))


def _classify_ti_status(reputation: str, provider: str, detection_info: str) -> tuple[str, str]:
    """Classify real stored threat-intel state into (status label, explanation).

    Strictly distinguishes No detection, Not found, Not checked, Lookup failed,
    Blocked by policy, and Detected states without treating missing data as safe.
    """
    rep = (reputation or "unknown").strip().lower()
    prov = (provider or "offline").strip().lower()
    det = (detection_info or "").strip().lower()

    if "status=blocked_by_policy" in det or "blocked_by_policy" in det:
        return "Blocked by policy", "Organization policy disabled external threat intelligence lookups."
    if any(tok in det for tok in ("status=error", "status=timeout", "status=rate_limited", "status=auth_error")):
        return "Lookup failed", "External threat intelligence lookup failed or was rate-limited. Indicator remains unverified."
    if "status=not_found" in det:
        return "Not found", "No existing report was found in the external provider. This does not prove the indicator is safe."
    if "status=skipped" in det:
        return "Not checked", "External API lookup was skipped (API key missing or limit reached)."
    if rep == "malicious":
        return "Malicious detection", "Threat intelligence reported malicious detections. Corroborate with case evidence."
    if rep == "suspicious":
        if prov in {"offline", ""}:
            return "Suspicious signal", "Static heuristic indicator flagged during offline triage (not externally checked)."
        return "Suspicious signal", "External or static checks flagged suspicious indicators."
    if rep == "clean" and prov not in {"offline", ""}:
        return "No detection", "No detections reported at lookup time. Missing or clean detections do not prove an indicator is safe."
    if prov in {"offline", ""} or not det:
        return "Not checked", "Analyzed offline only; no external threat intelligence lookup has been performed."
    return "Not found", "No conclusive threat intelligence report available."


def _select_ioc_from_table(table_key: str, ioc_keys: list[str]) -> None:
    """Handle ButtonColumn click in IOC Tracker tables to focus an indicator."""
    click = st.session_state.get(table_key)
    if click is None:
        return
    row_idx = getattr(click, "row", None)
    if row_idx is None and isinstance(click, dict):
        row_idx = click.get("row")
    if isinstance(row_idx, int) and 0 <= row_idx < len(ioc_keys):
        st.session_state["ioc_selected_key"] = ioc_keys[row_idx]


def _render_ioc_category_table(
    rows: list[dict[str, Any]],
    first_seen_map: dict[tuple[str, str], str],
    last_seen_map: dict[tuple[str, str], str],
    table_key: str,
    page_size: int,
    sort_mode: str,
) -> None:
    """Render a paginated, sortable IOC category table with safe defanged indicators."""
    if not rows:
        st.info("No indicators in this category match the current filters.", title="No matching IOCs")
        return

    rep_rank = {"malicious": 4, "suspicious": 3, "unknown": 2, "clean": 1}
    sorted_rows = list(rows)
    if sort_mode == "Oldest first":
        sorted_rows.sort(key=lambda r: str(r.get("investigated_at") or ""))
    elif sort_mode == "Most shared cases":
        sorted_rows.sort(key=lambda r: int(r.get("related_case_count") or 0), reverse=True)
    elif sort_mode == "Reputation (high to low)":
        sorted_rows.sort(key=lambda r: rep_rank.get(str(r.get("reputation") or "unknown").lower(), 0), reverse=True)
    else:
        sorted_rows.sort(key=lambda r: str(r.get("investigated_at") or ""), reverse=True)

    total = len(sorted_rows)
    total_pages = max(1, (total + page_size - 1) // page_size)
    pg_state_key = f"{table_key}_page"
    cur_page = min(max(int(st.session_state.get(pg_state_key, 1) or 1), 1), total_pages)
    st.session_state[pg_state_key] = cur_page
    start_idx = (cur_page - 1) * page_size
    end_idx = min(start_idx + page_size, total)
    page_rows = sorted_rows[start_idx:end_idx]
    ioc_keys = [f"{r['ioc_type']}||{r['ioc_value']}" for r in page_rows]

    st.caption(f"Showing **{start_idx + 1}–{end_idx}** of **{total}** indicator records")
    df = pd.DataFrame(
        [
            {
                "Indicator": _defang_ioc(str(r.get("ioc_type") or ""), str(r.get("ioc_value") or "")),
                "Type": _ioc_type_meta(str(r.get("ioc_type") or ""))[0],
                "Associated Case": r["case_id"],
                "TI Status": _classify_ti_status(
                    str(r.get("reputation") or ""),
                    str(r.get("provider") or ""),
                    str(r.get("detection_info") or ""),
                )[0],
                "Reputation": [str(r.get("reputation") or "unknown").lower()],
                "First Seen": first_seen_map.get((r["ioc_type"], r["ioc_value"]), r.get("investigated_at") or ""),
                "Last Seen": last_seen_map.get((r["ioc_type"], r["ioc_value"]), r.get("investigated_at") or ""),
                "Related Cases": int(r.get("related_case_count") or 0),
                "Action": ":material/search: Inspect",
            }
            for r in page_rows
        ]
    )
    df["First Seen"] = pd.to_datetime(df["First Seen"], utc=True, errors="coerce")
    df["Last Seen"] = pd.to_datetime(df["Last Seen"], utc=True, errors="coerce")
    st.dataframe(
        df,
        column_config={
            "Associated Case": st.column_config.TextColumn("Associated Case", pinned=True),
            "Reputation": st.column_config.MultiselectColumn(
                "Reputation",
                options=["malicious", "suspicious", "clean", "unknown"],
                color=["#EF4444", "#F59E0B", "#22C55E", "#64748B"],
            ),
            "Related Cases": st.column_config.NumberColumn("Related Cases", format="%d"),
            "First Seen": st.column_config.DatetimeColumn("First Seen", format="YYYY-MM-DD HH:mm"),
            "Last Seen": st.column_config.DatetimeColumn("Last Seen", format="YYYY-MM-DD HH:mm"),
            "Action": st.column_config.ButtonColumn(
                "Action",
                key=f"{table_key}_action",
                on_click=_select_ioc_from_table,
                args=(f"{table_key}_action", ioc_keys),
            ),
        },
        hide_index=True,
        alt="Organization-scoped Indicators of Compromise with defanged values, threat intel status, and timestamps",
    )
    if total_pages > 1:
        p1, p2, p3 = st.columns([1, 2, 1], vertical_alignment="center")
        if p1.button("Previous", key=f"{table_key}_prev", disabled=cur_page <= 1, width="stretch"):
            st.session_state[pg_state_key] = cur_page - 1
            st.rerun()
        p2.caption(f"Page **{cur_page}** of **{total_pages}**")
        if p3.button("Next", key=f"{table_key}_next", disabled=cur_page >= total_pages, width="stretch"):
            st.session_state[pg_state_key] = cur_page + 1
            st.rerun()


def _jump_to_pending_cases() -> None:
    st.session_state["flt_triage_preset"] = "Pending review"


@st.dialog("Confirm role change")
def _confirm_role_change_dialog(
    auth_ctx: AuthContext,
    target_user_id: str,
    target_email: str,
    current_role: str,
    new_role: str,
    org_name: str,
    db_path: Path | None,
) -> None:
    """Modal confirmation before updating a member's organization role."""
    st.info(
        f"Change role for **{target_email}** in **{org_name}** from `{current_role}` to `{new_role}`?",
        title="Review role change",
    )
    if new_role == "organization_admin":
        st.warning(
            "Granting `organization_admin` allows managing members, roles, policies, and viewing audit logs for this organization.",
            icon=":material/warning:",
        )
    elif current_role == "organization_admin" and new_role != "organization_admin":
        st.caption("Backend checks prevent removing or demoting the last active organization administrator.")
    c_cancel, c_confirm = st.columns(2)
    if c_cancel.button("Cancel", width="stretch", key=f"cancel_role_{target_user_id}"):
        st.rerun()
    if c_confirm.button(
        "Confirm role change",
        type="primary",
        icon=":material/check:",
        width="stretch",
        key=f"confirm_role_{target_user_id}",
    ):
        try:
            update_organization_member_role(
                auth_ctx,
                target_user_id=target_user_id,
                new_role=new_role,
                db_path=db_path,
            )
            st.cache_data.clear()
            st.success(f"Updated role for {target_email} to '{new_role}'.")
            st.rerun()
        except (AuthorizationError, ValueError) as err:
            st.error(str(err))


@st.dialog("Confirm member removal")
def _confirm_remove_member_dialog(
    auth_ctx: AuthContext,
    target_user_id: str,
    target_email: str,
    target_role: str,
    org_name: str,
    db_path: Path | None,
) -> None:
    """Modal confirmation before removing a member from the active organization."""
    st.warning(
        f"Remove **{target_email}** (`{target_role}`) from **{org_name}**? "
        "Their past investigations and audit history remain intact, and they will immediately lose access.",
        icon=":material/warning:",
    )
    c_cancel, c_confirm = st.columns(2)
    if c_cancel.button("Cancel", width="stretch", key=f"cancel_rem_{target_user_id}"):
        st.rerun()
    if c_confirm.button(
        "Confirm removal",
        type="primary",
        icon=":material/person_remove:",
        width="stretch",
        key=f"confirm_rem_{target_user_id}",
    ):
        try:
            removed = remove_organization_member(
                auth_ctx,
                target_user_id=target_user_id,
                db_path=db_path,
            )
            if removed:
                st.cache_data.clear()
                st.success(f"Removed {target_email} from {org_name}.")
                st.rerun()
            else:
                st.warning("Membership was not found.")
        except (AuthorizationError, ValueError) as err:
            st.error(str(err))


@st.dialog("Manage tenant organization")
def _manage_tenant_dialog(
    auth_ctx: AuthContext,
    tenant: dict[str, Any],
    db_path: Path | None,
) -> None:
    """Modal dialog for platform admins to update tenant policies inline."""
    st.markdown(f"**{tenant['name']}** (`{tenant['slug']}`)")
    st.caption(f"Organization ID: `{tenant['id']}` · Members: `{tenant.get('member_count', 0)}` · Cases: `{tenant.get('case_count', 0)}`")
    with st.form(f"dlg_tenant_form_{tenant['id']}", border=False):
        t_intel = st.toggle(
            "Allow external intelligence lookups (VirusTotal / URLScan.io)",
            value=bool(tenant.get("allow_external_intel", 0)),
            key=f"dlg_intel_{tenant['id']}",
        )
        t_active = st.toggle(
            "Organization active",
            value=bool(tenant.get("is_active", 1)),
            key=f"dlg_active_{tenant['id']}",
        )
        c_cancel, c_save = st.columns(2)
        cancel_clicked = c_cancel.form_submit_button("Cancel", width="stretch")
        save_clicked = c_save.form_submit_button("Save policy", type="primary", icon=":material/save:", width="stretch")
    if cancel_clicked:
        st.rerun()
    if save_clicked:
        try:
            update_organization_as_platform_admin(
                auth_ctx,
                target_organization_id=tenant["id"],
                allow_external_intel=t_intel,
                is_active=t_active,
                db_path=db_path,
            )
            st.cache_data.clear()
            st.success(f"Updated policy for {tenant['name']}.")
            st.rerun()
        except (AuthorizationError, ValueError) as err:
            st.error(str(err))


_SENSITIVE_AUDIT_KEYS = frozenset(
    {"password", "secret", "token", "access_token", "client_secret", "api_key", "apikey", "authorization", "cookie_secret"}
)


def _redact_audit_details(value: Any) -> Any:
    """Recursively mask any sensitive-looking keys before rendering or exporting audit metadata."""
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if str(k).strip().lower() in _SENSITIVE_AUDIT_KEYS else _redact_audit_details(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_audit_details(v) for v in value]
    return value


def _classify_audit_category(action: str, outcome: str) -> str:
    """Classify an audit event into a high-level SOC auditing category."""
    act = (action or "").lower()
    out = (outcome or "").lower()
    if out == "denied" or "unauthorized" in act or "blocked" in act or "denied" in act:
        return "Unauthorized / Denied"
    if any(k in act for k in ("login", "logout", "sign_in", "auth")):
        return "Login"
    if any(k in act for k in ("member", "role", "org_", "organization", "policy", "setting", "tenant")):
        return "Admin change"
    if any(k in act for k in ("case", "verdict", "triage", "report", "export", "ioc", "urlscan", "intel")):
        return "Case activity"
    return "Other"


def _select_audit_event_from_table(event_ids: list[str]) -> None:
    click = st.session_state.get("audit_tbl_action")
    if click is None:
        return
    row_idx = getattr(click, "row", None)
    if row_idx is None and isinstance(click, dict):
        row_idx = click.get("row")
    if isinstance(row_idx, int) and 0 <= row_idx < len(event_ids):
        st.session_state["audit_selected_event_id"] = event_ids[row_idx]


def _reset_audit_filters() -> None:
    st.session_state["audit_search_input"] = ""
    st.session_state["audit_category_filter"] = "All categories"
    st.session_state["audit_action_filter"] = "All actions"
    st.session_state["audit_actor_filter"] = "All users"
    st.session_state["audit_resource_filter"] = "All resources"
    st.session_state["audit_outcome_filter"] = "All outcomes"
    st.session_state["audit_date_range"] = "All time"
    st.session_state["audit_page_num"] = 1


def _render_audit_feed_body(
    auth_ctx: AuthContext,
    active_org_id: str,
    active_db_key: str,
    active_db_path: Path | None,
) -> None:
    """Render organization audit metrics, charts, filterable table, event detail view, and CSV export."""
    try:
        raw_logs = list_audit_logs_authorized(auth_ctx, limit=500, db_path=active_db_path)
    except AuthorizationError as err:
        st.error(str(err), title="Access denied")
        return

    if not raw_logs:
        st.info(
            "No audit events have been recorded for this organization yet. "
            "Sign-ins, investigations, policy changes, exports, and access denials will appear here automatically.",
            title="No audit history",
        )
        return

    # Filter bar with date range (controls header metrics + charts + table)
    with st.card("Search & filter audit events", icon=":material/filter_list:"):
        all_actions = ["All actions"] + sorted({str(r.get("action") or "") for r in raw_logs if r.get("action")})
        all_actors = ["All users"] + sorted({str(r.get("actor_email") or "") for r in raw_logs if r.get("actor_email")})
        all_resources = ["All resources"] + sorted({str(r.get("resource_type") or "") for r in raw_logs if r.get("resource_type")})
        all_categories = ["All categories", "Login", "Case activity", "Admin change", "Unauthorized / Denied", "Other"]

        rf1, rf2, rf3, rf4 = st.columns([1.6, 1.1, 1.1, 1.0])
        search_q = rf1.text_input(
            "Search user or action",
            key="audit_search_input",
            placeholder="Search email, action, or resource ID...",
        )
        category_flt = rf2.selectbox("Event category", options=all_categories, key="audit_category_filter")
        action_flt = rf3.selectbox("Filter action", options=all_actions, key="audit_action_filter")
        date_range = rf4.selectbox(
            "Date range (UTC)",
            options=["All time", "Last 30 days", "Last 7 days", "Last 24 hours"],
            key="audit_date_range",
        )

        rf5, rf6, rf7, rf8 = st.columns([1.2, 1.1, 1.0, 0.9], vertical_alignment="bottom")
        actor_flt = rf5.selectbox("Filter user", options=all_actors, key="audit_actor_filter")
        resource_flt = rf6.selectbox("Resource type", options=all_resources, key="audit_resource_filter")
        outcome_flt = rf7.selectbox(
            "Event status",
            options=["All outcomes", "success", "denied"],
            key="audit_outcome_filter",
        )
        rf8.button(
            "Reset filters",
            key="audit_reset_filters",
            icon=":material/filter_alt_off:",
            width="stretch",
            on_click=_reset_audit_filters,
        )

    # Apply date range filter first for KPI & chart context
    now_dt = pd.Timestamp.now(tz="UTC")
    cutoff_map = {
        "Last 30 days": now_dt - pd.Timedelta(days=30),
        "Last 7 days": now_dt - pd.Timedelta(days=7),
        "Last 24 hours": now_dt - pd.Timedelta(hours=24),
    }
    cutoff_ts = cutoff_map.get(date_range)

    enriched_logs: list[dict[str, Any]] = []
    for r in raw_logs:
        raw_ts = r.get("created_at")
        ts_val = pd.to_datetime(str(raw_ts) if raw_ts is not None else "", utc=True, errors="coerce")
        if cutoff_ts is not None and pd.notna(ts_val) and ts_val < cutoff_ts:
            continue
        item = dict(r)
        item["_category"] = _classify_audit_category(str(r.get("action") or ""), str(r.get("outcome") or ""))
        item["_ts"] = ts_val
        enriched_logs.append(item)

    # 5 Required Audit Statistics (computed strictly from real authorized records)
    total_events = len(enriched_logs)
    login_cnt = sum(1 for r in enriched_logs if r["_category"] == "Login")
    case_cnt = sum(1 for r in enriched_logs if r["_category"] == "Case activity")
    admin_cnt = sum(1 for r in enriched_logs if r["_category"] == "Admin change")
    denied_cnt = sum(1 for r in enriched_logs if r["_category"] == "Unauthorized / Denied")

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Total Events", total_events, border=True, help=f"Audit events in selected range ({date_range}).")
    k2.metric("Login Events", login_cnt, border=True)
    k3.metric("Case Activity", case_cnt, border=True)
    k4.metric("Administrative Changes", admin_cnt, border=True)
    k5.metric("Unauthorized Attempts", denied_cnt, border=True)

    # Activity Visualizations (3 semantic ECharts charts; graceful empty states)
    if enriched_logs:
        logs_df = pd.DataFrame(enriched_logs)
        logs_df["date_str"] = logs_df["_ts"].dt.strftime("%Y-%m-%d").fillna("Unknown")
        trend_df = (
            logs_df[logs_df["date_str"] != "Unknown"]
            .groupby("date_str")
            .size()
            .reset_index(name="Events")
            .sort_values("date_str")
            .rename(columns={"date_str": "Date"})
        )
        cat_df = (
            logs_df["_category"].value_counts().rename_axis("Category").reset_index(name="Count")
        )
        action_df = (
            logs_df["action"].value_counts().head(8).rename_axis("Action").reset_index(name="Count")
        )

        vc1, vc2, vc3 = st.columns([1.2, 1.0, 1.2])
        with vc1:
            _render_trend_chart(
                trend_df.rename(columns={"Events": "Cases"}) if not trend_df.empty else trend_df,
                "Events over time",
                ":material/calendar_month:",
                "Area chart showing daily security audit event volume",
            )
        with vc2:
            _render_donut_chart(
                cat_df,
                "Category",
                "Activity by category",
                ":material/pie_chart:",
                "Donut chart of audit events grouped by security category",
                _AUDIT_CATEGORY_COLORS,
            )
        with vc3:
            _render_bar_chart(
                action_df,
                "Top audit actions",
                ":material/bar_chart:",
                "Bar chart showing the most frequent audit actions in this organization",
            )
    else:
        st.info(f"No audit events fall within **{date_range}**.", title="Empty date window")

    # Apply remaining filters
    filtered_logs = enriched_logs
    if search_q.strip():
        sq = search_q.strip().lower()
        filtered_logs = [
            r
            for r in filtered_logs
            if sq in str(r.get("actor_email") or "").lower()
            or sq in str(r.get("action") or "").lower()
            or sq in str(r.get("resource_id") or "").lower()
            or sq in str(r.get("resource_type") or "").lower()
        ]
    if category_flt != "All categories":
        filtered_logs = [r for r in filtered_logs if r["_category"] == category_flt]
    if action_flt != "All actions":
        filtered_logs = [r for r in filtered_logs if r.get("action") == action_flt]
    if actor_flt != "All users":
        filtered_logs = [r for r in filtered_logs if r.get("actor_email") == actor_flt]
    if resource_flt != "All resources":
        filtered_logs = [r for r in filtered_logs if r.get("resource_type") == resource_flt]
    if outcome_flt != "All outcomes":
        filtered_logs = [r for r in filtered_logs if r.get("outcome") == outcome_flt]

    if not filtered_logs:
        st.info(
            "No audit events match the current search and filter criteria. Click **Reset filters** to view all events.",
            title="No matching audit events",
        )
        return

    # Paginated Read-Only Audit Activity Table
    with st.card("Audit activity log (read-only)", icon=":material/table_rows:"):
        pg_c1, pg_c2 = st.columns([3, 1], vertical_alignment="center")
        page_size = pg_c2.selectbox("Rows / page", options=[15, 25, 50], index=0, key="audit_page_size")
        total_flt = len(filtered_logs)
        total_pages = max(1, (total_flt + page_size - 1) // page_size)
        cur_page = min(max(int(st.session_state.get("audit_page_num", 1) or 1), 1), total_pages)
        st.session_state["audit_page_num"] = cur_page
        start_i = (cur_page - 1) * page_size
        end_i = min(start_i + page_size, total_flt)
        page_logs = filtered_logs[start_i:end_i]
        page_ids = [str(r.get("id", "")) for r in page_logs]
        pg_c1.caption(f"Showing **{start_i + 1}–{end_i}** of **{total_flt}** authorized audit records (append-only).")

        audit_df = pd.DataFrame(
            [
                {
                    "Timestamp (UTC)": r["created_at"],
                    "User": r.get("actor_email") or "N/A",
                    "Category": [r["_category"]],
                    "Action": r.get("action") or "",
                    "Resource": f"{r.get('resource_type') or 'system'}:{r.get('resource_id') or '-'}",
                    "Organization": r.get("organization_id") or active_org_id,
                    "Status": [r.get("outcome") or "success"],
                    "Details": json.dumps(_redact_audit_details(r.get("details") or {})),
                    "Inspect": ":material/visibility: Details",
                }
                for r in page_logs
            ]
        )
        audit_df["Timestamp (UTC)"] = pd.to_datetime(audit_df["Timestamp (UTC)"], utc=True, errors="coerce")
        st.dataframe(
            audit_df,
            column_config={
                "Timestamp (UTC)": st.column_config.DatetimeColumn("Timestamp (UTC)", format="YYYY-MM-DD HH:mm:ss"),
                "Category": st.column_config.MultiselectColumn(
                    "Category",
                    options=["Login", "Case activity", "Admin change", "Unauthorized / Denied", "Other"],
                    color=["#38BDF8", "#22C55E", "#F59E0B", "#EF4444", "#64748B"],
                ),
                "Status": st.column_config.MultiselectColumn(
                    "Status",
                    options=["success", "denied"],
                    color=["#22C55E", "#EF4444"],
                ),
                "Inspect": st.column_config.ButtonColumn(
                    "Inspect",
                    key="audit_tbl_action",
                    on_click=_select_audit_event_from_table,
                    args=(page_ids,),
                ),
            },
            hide_index=True,
            alt="Read-only organization-scoped security audit logs",
        )
        if total_pages > 1:
            p1, p2, p3 = st.columns([1, 2, 1], vertical_alignment="center")
            if p1.button("Previous", key="audit_prev_page", disabled=cur_page <= 1, width="stretch"):
                st.session_state["audit_page_num"] = cur_page - 1
                st.rerun()
            p2.caption(f"Page **{cur_page}** of **{total_pages}**")
            if p3.button("Next", key="audit_next_page", disabled=cur_page >= total_pages, width="stretch"):
                st.session_state["audit_page_num"] = cur_page + 1
                st.rerun()

        # Sanitized CSV Export
        safe_audit_df = pd.DataFrame(
            [
                {
                    "Event ID": r.get("id"),
                    "Timestamp (UTC)": r.get("created_at"),
                    "User": r.get("actor_email"),
                    "Category": r["_category"],
                    "Action": r.get("action"),
                    "Resource Type": r.get("resource_type"),
                    "Resource ID": r.get("resource_id"),
                    "Organization": r.get("organization_id"),
                    "Status": r.get("outcome"),
                    "Details": json.dumps(_redact_audit_details(r.get("details") or {})),
                }
                for r in filtered_logs
            ]
        ).map(sanitize_csv_cell)
        csv_bytes = safe_audit_df.to_csv(index=False).encode("utf-8")
        exp_l, exp_r = st.columns([1.4, 2.6], vertical_alignment="center")
        exp_l.download_button(
            "Download sanitized Audit Log CSV",
            data=csv_bytes,
            file_name=f"{active_org_id}_audit_logs.csv",
            mime="text/csv",
            icon=":material/download:",
            width="stretch",
            key="audit_csv_download_btn",
            on_click=_audit_export,
            args=(auth_ctx, active_db_key, "audit_csv_exported", "audit_logs", f"rows={len(safe_audit_df)}"),
        )
        exp_r.caption(
            f"Prepared size: `{_format_file_size(len(csv_bytes))}` · Sensitive keys redacted & CSV formulas neutralized."
        )

    # Expandable Event Detail View
    event_map = {str(r.get("id", "")): r for r in filtered_logs}
    event_ids_all = list(event_map.keys())
    if st.session_state.get("audit_selected_event_id") not in event_ids_all:
        st.session_state["audit_selected_event_id"] = event_ids_all[0]

    with st.expander("Event detail inspector", icon=":material/troubleshoot:", expanded=False):
        sel_eid = st.selectbox(
            "Select audit event",
            options=event_ids_all,
            format_func=lambda eid: (
                f"#{eid} — {event_map[eid].get('action')} | "
                f"{event_map[eid].get('actor_email')} | "
                f"{event_map[eid].get('created_at')}"
            ),
            key="audit_selected_event_id",
        )
        ev = event_map[sel_eid]
        out_badge = (
            ":green-badge[:material/check_circle: success]"
            if ev.get("outcome") == "success"
            else ":red-badge[:material/block: denied]"
        )
        st.markdown(f"**Event #{ev.get('id')}** &nbsp; {out_badge} &nbsp; :blue-badge[{ev['_category']}]")
        st.table(
            {
                ":material/tag: Event ID": str(ev.get("id")),
                ":material/person: Actor": f"{ev.get('actor_email') or 'N/A'} (user_id: {ev.get('actor_user_id') or 'N/A'})",
                ":material/bolt: Action": str(ev.get("action") or "N/A"),
                ":material/category: Resource type": str(ev.get("resource_type") or "N/A"),
                ":material/fingerprint: Resource identifier": str(ev.get("resource_id") or "N/A"),
                ":material/corporate_fare: Organization ID": str(ev.get("organization_id") or active_org_id),
                ":material/schedule: Timestamp (UTC)": str(ev.get("created_at") or "N/A"),
            },
            border="horizontal",
        )
        st.markdown("**Metadata (secrets redacted)**")
        st.json(_redact_audit_details(ev.get("details") or {}))

    st.caption(
        "Audit logs are immutable, append-only, and strictly scoped to the active organization. "
        "No events can be edited or deleted through this interface."
    )


@st.fragment(run_every=30)
def _render_audit_feed_live(
    auth_ctx: AuthContext,
    active_org_id: str,
    active_db_key: str,
    active_db_path: Path | None,
) -> None:
    """Auto-refreshing 30-second audit log fragment."""
    st.caption(":green-badge[:material/sensors: Live feed active · refreshing every 30s]")
    _render_audit_feed_body(auth_ctx, active_org_id, active_db_key, active_db_path)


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
active_db_key = _active_storage_key()
active_db_path = _db_path_arg(active_db_key)
pending_signup_cnt = (
    cached_pending_user_count(active_db_key, active_role_key, auth_ctx)
    if auth_ctx.is_platform_admin
    else 0
)

workspace_nav: list[str] = ["Dashboard"]
if has_permission(auth_ctx.role, "investigate_email"):
    workspace_nav.append("Email Investigation")
workspace_nav.append("IOC Tracker")
if has_permission(auth_ctx.role, "export_reports"):
    workspace_nav.append("Reports")

admin_nav: list[str] = []
if (
    has_permission(auth_ctx.role, "manage_members")
    or has_permission(auth_ctx.role, "manage_org_settings")
    or auth_ctx.is_platform_admin
):
    admin_nav.append("Organization Admin")
if has_permission(auth_ctx.role, "view_audit_logs"):
    admin_nav.append("Audit Logs")

nav_options: list[str] = workspace_nav + admin_nav

_NAV_LABELS: dict[str, str] = {
    "Dashboard": ":material/dashboard:  Dashboard",
    "Email Investigation": ":material/search:  Email Investigation",
    "IOC Tracker": ":material/fingerprint:  IOC Tracker",
    "Reports": ":material/description:  Reports",
    "Organization Admin": ":material/admin_panel_settings:  Organization Admin",
    "Audit Logs": ":material/receipt_long:  Audit Logs",
}

_admin_separator_css = ""
if admin_nav:
    first_admin_idx = len(workspace_nav) + 1
    _admin_separator_css = f"""
    .st-key-nav_page [role="radiogroup"] > label:nth-of-type({first_admin_idx}) {{
        margin-top: 24px;
        position: relative;
    }}
    .st-key-nav_page [role="radiogroup"] > label:nth-of-type({first_admin_idx})::before {{
        content: "ADMINISTRATION";
        position: absolute;
        top: -17px;
        left: 6px;
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        color: #94A3B8;
        pointer-events: none;
    }}
    """

_profile_active_css = ""
if st.session_state.get("active_view") == "Profile":
    _profile_active_css = """
    .st-key-nav_page [role="radiogroup"] > label:has(input:checked) {
        background-color: transparent;
        border-color: transparent;
        border-left: 3px solid transparent;
        font-weight: 400;
    }
    .st-key-open_profile_btn button {
        background-color: rgba(56, 189, 248, 0.14);
        border: 1px solid rgba(56, 189, 248, 0.45);
        color: #E2E8F0;
    }
    """

st.html(
    f"""
    <style>
    .st-key-nav_page [role="radiogroup"] {{
        gap: 3px;
        width: 100%;
    }}
    .st-key-nav_page [role="radiogroup"] > label {{
        width: 100%;
        padding: 6px 10px;
        border-radius: 7px;
        border: 1px solid transparent;
        border-left: 3px solid transparent;
        cursor: pointer;
        margin: 0;
        transition: background-color 140ms ease, border-color 140ms ease;
    }}
    .st-key-nav_page [role="radiogroup"] > label:hover {{
        background-color: rgba(56, 189, 248, 0.08);
        border-color: #1E293B;
    }}
    .st-key-nav_page [role="radiogroup"] > label:has(input:checked) {{
        background-color: rgba(56, 189, 248, 0.14);
        border-color: rgba(56, 189, 248, 0.28);
        border-left: 3px solid #38BDF8;
        font-weight: 600;
    }}
    .st-key-nav_page [role="radiogroup"] > label:focus-within {{
        outline: 2px solid #38BDF8;
        outline-offset: 2px;
    }}
    .st-key-sidebar_shell {{
        display: flex;
        flex-direction: column;
        min-height: calc(100vh - 88px);
        min-height: calc(100dvh - 88px);
    }}
    .st-key-sidebar_footer {{
        margin-top: auto;
        padding-top: 12px;
    }}
    {_admin_separator_css}
    {_profile_active_css}
    </style>
    """
)

with st.sidebar:
    try:
        is_light_theme = getattr(st.context.theme, "type", "dark") == "light"
    except Exception:
        is_light_theme = False
    logo_dir = PROJECT_ROOT / "static" / "images"
    logo_path = logo_dir / ("vphishing_logo_light.png" if is_light_theme else "vphishing_logo.png")
    icon_path = logo_dir / "vphishing_icon.png"
    if logo_path.exists() and icon_path.exists():
        st.logo(str(logo_path), size="large", icon_image=str(icon_path))

    with st.container(key="sidebar_shell", gap="xsmall"):
        # 1. Compact branding subtitle right below the top st.logo header bar
        st.caption("SECURITY OPERATIONS · v2.0")
        st.divider(gap="xsmall")

        # 2. Workspace (+ separated Administration section when authorized)
        with st.container(gap="xxsmall"):
            st.caption("WORKSPACE")
            page = st.radio(
                "Navigation",
                nav_options,
                format_func=lambda opt: _NAV_LABELS.get(opt, opt),
                label_visibility="collapsed",
                width="stretch",
                key="nav_page",
                on_change=_clear_active_view,
            )

        if auth_ctx.is_platform_admin and pending_signup_cnt > 0:
            with st.container(border=True, gap="xxsmall"):
                st.markdown(
                    f":orange-badge[:material/person_add: {pending_signup_cnt} pending]"
                )
                st.caption("Verified account(s) awaiting access.")
                st.button(
                    "Review requests",
                    key="sidebar_pending_btn",
                    icon=":material/arrow_forward:",
                    width="stretch",
                    on_click=_navigate_to_page,
                    args=("Organization Admin",),
                )

        # Bottom-pinned Organization + User Profile + Sign out (flex margin-top: auto)
        with st.container(key="sidebar_footer", gap="xsmall"):
            st.divider(gap="xsmall")

            # 3. Organization section
            with st.container(gap="xxsmall"):
                st.caption("ORGANIZATION")
                with st.container(border=True, gap="xxsmall"):
                    st.markdown(f":material/corporate_fare: **{auth_ctx.organization_name}**")
                    if auth_ctx.auth_mode == "oidc" and len(auth_ctx.memberships) > 1 and not getattr(st.user, "org_id", None):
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

            # 4. User Profile + Sign out card
            raw_name = (auth_ctx.display_name or auth_ctx.email or "Analyst").strip()
            display_label = (
                raw_name.split("@")[0].replace(".", " ").title() if "@" in raw_name else raw_name
            )
            with st.container(border=True, gap="xxsmall"):
                st.markdown(f":material/account_circle: **{display_label}**", help=auth_ctx.email)
                st.markdown(_role_badge_md(auth_ctx.role, auth_ctx.is_platform_admin))
                st.button(
                    "Profile & settings",
                    key="open_profile_btn",
                    icon=":material/manage_accounts:",
                    width="stretch",
                    on_click=_open_profile_view,
                )

                if auth_ctx.auth_mode == "oidc":
                    if st.button("Sign out", icon=":material/logout:", width="stretch"):
                        _clear_tenant_session_state(clear_auth_tracking=True)
                        st.logout()
                else:
                    st.caption("Localhost dev (`127.0.0.1`)")
                    st.text_input(
                        "Analyst handle",
                        key="analyst_handle",
                        max_chars=64,
                        help="Recorded on case history and verdict updates. Configure .streamlit/secrets.toml for Auth0 OIDC login.",
                    )

if st.session_state.get("active_view") == "Profile":
    page = "Profile"

st.title("VPhishing SOC Platform", icon=":material/shield:", anchor=False)
intel_policy_badge = (
    ":green-badge[:material/public: External intel: Enabled]"
    if auth_ctx.allow_external_intel
    else ":gray-badge[:material/shield_lock: External intel: Offline only]"
)
st.markdown(
    f":blue-badge[:material/corporate_fare: {auth_ctx.organization_name}] "
    f"{_role_badge_md(auth_ctx.role, auth_ctx.is_platform_admin)} "
    f"{intel_policy_badge}"
)
st.caption("Phishing email triage, IOC enrichment, cross-case correlation, and threat intelligence.")

if auth_ctx.is_platform_admin and pending_signup_cnt > 0 and page != "Organization Admin":
    bn1, bn2 = st.columns([4, 1.4], vertical_alignment="center")
    bn1.warning(
        f"{pending_signup_cnt} verified Auth0 account(s) awaiting organization access.",
        title="Pending access requests",
        icon=":material/person_add:",
    )
    bn2.button(
        "Manage access",
        key="header_pending_btn",
        type="primary",
        icon=":material/admin_panel_settings:",
        width="stretch",
        on_click=_navigate_to_page,
        args=("Organization Admin",),
    )


# -----------------------------
# DASHBOARD PAGE
# -----------------------------
if page == "Dashboard":
    st.header("SOC Investigation Dashboard", icon=":material/dashboard:", anchor=False)
    st.caption(
        "Real-time organization-scoped overview of phishing triage activity, risk posture, IOC trends, and security alerts."
    )

    # SOC Quick Actions (permission-aware; navigates strictly to existing pages)
    with st.container(border=True, gap="xxsmall"):
        st.caption("QUICK ACTIONS")
        qa_cols = st.columns(4)
        with qa_cols[0]:
            st.button(
                "Analyze Email",
                key="qa_analyze_email",
                type="primary",
                icon=":material/search:",
                width="stretch",
                disabled=not has_permission(auth_ctx.role, "investigate_email"),
                help="Upload and triage a suspicious .eml file"
                if has_permission(auth_ctx.role, "investigate_email")
                else "Read-only role: email investigation is not permitted.",
                on_click=_navigate_to_page,
                args=("Email Investigation",),
            )
        with qa_cols[1]:
            st.button(
                "View Cases",
                key="qa_view_cases",
                icon=":material/folder_open:",
                width="stretch",
                on_click=_jump_to_pending_cases,
            )
        with qa_cols[2]:
            st.button(
                "Threat Intelligence",
                key="qa_threat_intel",
                icon=":material/fingerprint:",
                width="stretch",
                on_click=_navigate_to_page,
                args=("IOC Tracker",),
            )
        with qa_cols[3]:
            st.button(
                "View Reports",
                key="qa_view_reports",
                icon=":material/description:",
                width="stretch",
                disabled=not has_permission(auth_ctx.role, "export_reports"),
                on_click=_navigate_to_page,
                args=("Reports",),
            )

    all_cases = cached_list_cases(active_db_key, active_org_id, active_role_key, auth_ctx)
    if all_cases and (
        not st.session_state.get("selected_case_id")
        or not any(c["case_id"] == st.session_state.get("selected_case_id") for c in all_cases)
    ):
        st.session_state["selected_case_id"] = all_cases[0]["case_id"]

    if not all_cases:
        st.info(
            "No persisted investigations yet for this organization. Use Analyze Email above to triage a .eml file."
            if has_permission(auth_ctx.role, "investigate_email")
            else "No persisted investigations yet for this organization.",
            title="No cases recorded",
        )
        # Still surface real RBAC/policy security alerts for authorized administrators on empty dashboards
        if has_permission(auth_ctx.role, "view_audit_logs"):
            with st.card("Recent security alerts", icon=":material/notifications_active:"):
                try:
                    empty_audit = list_audit_logs_authorized(auth_ctx, limit=30, db_path=active_db_path)
                except AuthorizationError:
                    empty_audit = []
                denied_alerts = [
                    r for r in empty_audit
                    if r.get("outcome") == "denied"
                    or "policy" in str(r.get("action") or "").lower()
                    or "blocked" in str(r.get("action") or "").lower()
                ][:5]
                if denied_alerts:
                    for al in denied_alerts:
                        st.warning(
                            f"**{al['action']}** · `{al['resource_type'] or 'system'}` · `{al['created_at']}`",
                            icon=":material/shield:",
                        )
                else:
                    st.caption(
                        "No denied or policy-blocked audit events recorded yet. "
                        "Note: VPhishing does not maintain a separate alerts table."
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

        # KPI Cards (all 7 real tenant-scoped database counts)
        kpi_row1 = st.columns(4)
        kpi_row1[0].metric(
            "Total Cases", total_cases, border=True, help="Total persisted investigations in this organization."
        )
        kpi_row1[1].metric(
            "Pending Review",
            pending_cnt,
            border=True,
            help="Cases awaiting final analyst verdict.",
        )
        kpi_row1[2].metric(
            "High Risk",
            high_risk_cnt,
            border=True,
            help="Cases with automated risk score >= 50 or priority HIGH/CRITICAL.",
        )
        kpi_row1[3].metric(
            "Unique IOCs",
            unique_ioc_count,
            border=True,
            help="Distinct URLs, domains, IPs, emails, and SHA-256 hashes extracted.",
        )

        kpi_row2 = st.columns(3)
        kpi_row2[0].metric("Malicious", malicious_cnt, border=True, help="Analyst-confirmed malicious verdicts.")
        kpi_row2[1].metric("Suspicious", suspicious_cnt, border=True, help="Analyst-confirmed suspicious verdicts.")
        kpi_row2[2].metric("Benign", benign_cnt, border=True, help="Analyst-confirmed benign verdicts.")

        # Recent Investigations & Recent Security Alerts side by side
        recent_cases = all_cases[:8]
        recent_case_ids = [c["case_id"] for c in recent_cases]
        ri_col, al_col = st.columns([1.8, 1.2])
        with ri_col.card("Recent investigations", icon=":material/history:"):
            recent_df = pd.DataFrame(
                [
                    {
                        "Case ID": c["case_id"],
                        "Sender": c.get("sender") or c.get("filename") or "N/A",
                        "Verdict": [c["verdict"]],
                        "Priority": [c["priority"]],
                        "Status": _case_status_label(c["verdict"]),
                        "Created (UTC)": c["created_at"],
                        "Action": ":material/visibility: Inspect",
                    }
                    for c in recent_cases
                ]
            )
            recent_df["Created (UTC)"] = pd.to_datetime(
                recent_df["Created (UTC)"], utc=True, errors="coerce"
            )
            st.dataframe(
                recent_df,
                column_config={
                    "Case ID": st.column_config.TextColumn("Case ID", pinned=True),
                    "Verdict": st.column_config.MultiselectColumn(
                        "Verdict",
                        options=list(_VERDICT_COLORS.keys()),
                        color=list(_VERDICT_COLORS.values()),
                    ),
                    "Priority": st.column_config.MultiselectColumn(
                        "Risk Priority",
                        options=list(_PRIORITY_COLORS.keys()),
                        color=list(_PRIORITY_COLORS.values()),
                    ),
                    "Created (UTC)": st.column_config.DatetimeColumn(
                        "Created Date", format="YYYY-MM-DD HH:mm"
                    ),
                    "Action": st.column_config.ButtonColumn(
                        "Action",
                        key="recent_inv_action",
                        on_click=_select_recent_case_from_table,
                        args=(recent_case_ids,),
                    ),
                },
                hide_index=True,
                alt="Latest phishing investigation cases in the active organization",
            )

        with al_col.card("Recent security alerts", icon=":material/notifications_active:"):
            alert_items: list[dict[str, str]] = []
            # Source 1: Real high/critical risk cases in the active organization
            for c in sorted(
                [x for x in all_cases if x["priority"] in {"HIGH", "CRITICAL"} or x["risk_score"] >= 50],
                key=lambda x: (-int(x["risk_score"] or 0), x["created_at"]),
            )[:3]:
                alert_items.append(
                    {
                        "severity": c["priority"],
                        "desc": f"High-risk score ({c['risk_score']}/100) on {c['filename']}",
                        "case": c["case_id"],
                        "ts": c["created_at"],
                    }
                )
            # Source 2: Real denied/policy audit events (only for authorized admins)
            if has_permission(auth_ctx.role, "view_audit_logs"):
                try:
                    sec_logs = list_audit_logs_authorized(auth_ctx, limit=50, db_path=active_db_path)
                except AuthorizationError:
                    sec_logs = []
                for r in sec_logs:
                    if len(alert_items) >= 5:
                        break
                    if (
                        r.get("outcome") == "denied"
                        or "policy" in str(r.get("action") or "").lower()
                        or "blocked" in str(r.get("action") or "").lower()
                    ):
                        alert_items.append(
                            {
                                "severity": "HIGH" if r.get("outcome") == "denied" else "MEDIUM",
                                "desc": f"Audit: {r['action']} ({r['outcome']})",
                                "case": r.get("resource_id") or r.get("resource_type") or "—",
                                "ts": r["created_at"],
                            }
                        )

            if alert_items:
                for al in alert_items[:5]:
                    with st.container(border=True, gap="xxsmall"):
                        st.markdown(f"{_priority_badge_md(al['severity'])} **{al['desc']}**")
                        st.caption(f"Ref: `{al['case']}` · `{al['ts']}`")
            else:
                st.caption("No high-risk cases or denied security events recorded in this organization.")
            st.caption(
                "Note: No standalone alerts table exists; alerts are derived strictly from persisted high-risk cases"
                + (" and denied/policy audit logs." if has_permission(auth_ctx.role, "view_audit_logs") else ".")
            )

        cases_with_attachments = {
            r["case_id"] for r in all_iocs if r.get("ioc_type") == "sha256_hashes"
        }

        # Charts & Analytics with tenant-scoped Date Range Filter
        cases_df = pd.DataFrame(all_cases)
        cases_df["date"] = cases_df["created_at"].str.slice(0, 10)
        cases_df["_ts"] = pd.to_datetime(cases_df["created_at"], utc=True, errors="coerce")

        ch_hdr, ch_flt = st.columns([2, 1.4], vertical_alignment="center")
        ch_hdr.subheader("Analytics & trends", icon=":material/monitoring:", anchor=False)
        chart_range = ch_flt.segmented_control(
            "Date range",
            options=["All time", "Last 30 days", "Last 7 days"],
            default="All time",
            label_visibility="collapsed",
            key="dashboard_chart_range",
        ) or "All time"

        chart_cases_df = cases_df
        chart_case_ids: set[str] | None = None
        if chart_range in {"Last 7 days", "Last 30 days"}:
            days = 7 if chart_range == "Last 7 days" else 30
            cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(days=days)
            chart_cases_df = cases_df[cases_df["_ts"] >= cutoff]
            chart_case_ids = set(chart_cases_df["case_id"].tolist())

        verdict_df = (
            chart_cases_df["verdict"].value_counts().rename_axis("Verdict").reset_index(name="Count")
            if not chart_cases_df.empty
            else pd.DataFrame(columns=["Verdict", "Count"])
        )
        priority_df = (
            chart_cases_df["priority"].value_counts().rename_axis("Priority").reset_index(name="Count")
            if not chart_cases_df.empty
            else pd.DataFrame(columns=["Priority", "Count"])
        )
        timeline_df = (
            chart_cases_df.groupby("date", as_index=False)[["case_id"]]
            .count()
            .rename(columns={"date": "Date", "case_id": "Cases"})
            .sort_values("Date")
            if not chart_cases_df.empty
            else pd.DataFrame(columns=["Date", "Cases"])
        )

        c1, c2, c3 = st.columns(3)
        with c1:
            _render_donut_chart(
                verdict_df,
                "Verdict",
                "Cases by verdict",
                ":material/gavel:",
                "Donut chart of investigated cases grouped by analyst verdict",
                _VERDICT_COLORS,
            )
        with c2:
            _render_priority_bar_chart(
                priority_df,
                "Cases by priority",
                ":material/priority_high:",
                "Horizontal bar chart of investigated cases grouped by risk priority",
            )
        with c3:
            _render_trend_chart(
                timeline_df,
                "Cases over time",
                ":material/calendar_month:",
                "Area chart showing daily phishing investigation volume",
            )

        chart_iocs = (
            [r for r in all_iocs if r.get("case_id") in chart_case_ids]
            if chart_case_ids is not None
            else all_iocs
        )
        if chart_iocs:
            ioc_df = pd.DataFrame(chart_iocs)
            ioc_type_df = (
                ioc_df["ioc_type"].value_counts().rename_axis("IOC Type").reset_index(name="Count")
            )
            rep_df = (
                ioc_df["reputation"]
                .value_counts()
                .rename_axis("Reputation")
                .reset_index(name="Count")
            )
        else:
            ioc_type_df = pd.DataFrame(columns=["IOC Type", "Count"])
            rep_df = pd.DataFrame(columns=["Reputation", "Count"])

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
                color_map=_REPUTATION_COLORS,
                category_col="Reputation",
            )

        # Case Management Workspace (Listing, Search/Filter/Pagination & Case Detail View)
        with st.card("Case management", icon=":material/folder_managed:"):
            cm_hdr_l, cm_hdr_r = st.columns([3.2, 1], vertical_alignment="center")
            with cm_hdr_l:
                st.caption(
                    "Tenant-scoped incident queue. Search, filter, inspect evidence, record verdicts, and export case reports."
                )
                st.markdown(
                    f":blue-badge[:material/corporate_fare: {auth_ctx.organization_name}] &nbsp; "
                    f":gray-badge[:material/folder: {total_cases} total cases]"
                )
            with cm_hdr_r:
                st.button(
                    "New case",
                    key="cm_new_case_btn",
                    type="primary",
                    icon=":material/add_circle:",
                    width="stretch",
                    disabled=not has_permission(auth_ctx.role, "investigate_email"),
                    help="Start a new phishing email investigation"
                    if has_permission(auth_ctx.role, "investigate_email")
                    else "Read-only role: creating new cases is not permitted.",
                    on_click=_navigate_to_page,
                    args=("Email Investigation",),
                )

            # Case Statistics (all values computed from live tenant-scoped cases)
            open_cases_cnt = pending_cnt
            cs1, cs2, cs3, cs4, cs5, cs6 = st.columns(6)
            cs1.metric("Total Cases", total_cases, border=True, help="Total cases stored for this organization.")
            cs2.metric(
                "Open Cases",
                open_cases_cnt,
                border=True,
                help="Derived from cases with verdict 'Pending analyst review' (no separate status column exists in DB).",
            )
            cs3.metric("Pending Review", pending_cnt, border=True, help="Cases awaiting final analyst verdict.")
            cs4.metric("Malicious", malicious_cnt, border=True, help="Analyst-confirmed malicious verdicts.")
            cs5.metric("Suspicious", suspicious_cnt, border=True, help="Analyst-confirmed suspicious verdicts.")
            cs6.metric("Benign", benign_cnt, border=True, help="Analyst-confirmed benign verdicts.")

            triage_preset = st.pills(
                "Quick triage filter",
                options=["All", "Pending review", "High / Critical", "Has attachments", "Malicious"],
                default="All",
                key="flt_triage_preset",
            )
            f1, f2, f3, f4 = st.columns(4)
            search_case_id = f1.text_input(
                "Search Case ID or file",
                key="flt_case_id",
                placeholder="CASE-... or filename",
            )
            search_sender = f2.text_input(
                "Search sender",
                key="flt_sender",
                placeholder="sender@domain",
            )
            filter_verdict = f3.selectbox(
                "Filter verdict", ["All"] + list(VALID_VERDICTS), key="flt_verdict"
            )
            filter_priority = f4.selectbox(
                "Filter priority", ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"], key="flt_priority"
            )

            s1, s2, s3, s4, s5 = st.columns([1.1, 1.1, 1.2, 0.8, 0.8], vertical_alignment="bottom")
            filter_status = s1.selectbox(
                "Filter status",
                ["All"] + list(VALID_CASE_STATUSES),
                key="flt_status",
                help="Filter cases by persisted workflow status (Open, In Progress, Escalated, Closed).",
            )
            date_options = ["All dates"] + sorted(cases_df["date"].unique().tolist(), reverse=True)
            filter_date = s2.selectbox("Filter date (UTC)", date_options, key="flt_date")
            sort_mode = s3.selectbox(
                "Sort order",
                ["Newest first", "Oldest first", "Risk score (high to low)", "Risk score (low to high)"],
                key="flt_sort",
            )
            page_size = s4.selectbox("Rows / page", options=[10, 25, 50], index=0, key="cm_page_size")
            s5.button(
                "Reset filters",
                key="cm_reset_filters",
                icon=":material/filter_alt_off:",
                width="stretch",
                on_click=_reset_cm_filters,
            )

            filtered_cases = list(all_cases)
            if triage_preset == "Pending review":
                filtered_cases = [c for c in filtered_cases if c["verdict"] == "Pending analyst review"]
            elif triage_preset == "High / Critical":
                filtered_cases = [
                    c for c in filtered_cases if c["priority"] in {"HIGH", "CRITICAL"} or c["risk_score"] >= 50
                ]
            elif triage_preset == "Has attachments":
                filtered_cases = [c for c in filtered_cases if c["case_id"] in cases_with_attachments]
            elif triage_preset == "Malicious":
                filtered_cases = [c for c in filtered_cases if c["verdict"] == "Malicious"]
            if search_case_id.strip():
                q_id = search_case_id.strip().lower()
                filtered_cases = [
                    c
                    for c in filtered_cases
                    if q_id in c["case_id"].lower()
                    or q_id in str(c.get("filename") or "").lower()
                    or q_id in str(c.get("email_subject") or "").lower()
                ]
            if search_sender.strip():
                q_snd = search_sender.strip().lower()
                filtered_cases = [c for c in filtered_cases if q_snd in str(c.get("sender") or "").lower()]
            if filter_verdict != "All":
                filtered_cases = [c for c in filtered_cases if c["verdict"] == filter_verdict]
            if filter_priority != "All":
                filtered_cases = [c for c in filtered_cases if c["priority"] == filter_priority]
            if filter_status != "All":
                filtered_cases = [
                    c for c in filtered_cases if _case_status_label(c["verdict"], c.get("case_status")) == filter_status
                ]
            if filter_date != "All dates":
                filtered_cases = [
                    c for c in filtered_cases if c["created_at"].startswith(filter_date)
                ]

            if sort_mode == "Oldest first":
                filtered_cases = sorted(filtered_cases, key=lambda c: c["created_at"])
            elif sort_mode == "Risk score (high to low)":
                filtered_cases = sorted(filtered_cases, key=lambda c: c["risk_score"], reverse=True)
            elif sort_mode == "Risk score (low to high)":
                filtered_cases = sorted(filtered_cases, key=lambda c: c["risk_score"])

            if filtered_cases:
                total_filtered = len(filtered_cases)
                total_pages = max(1, (total_filtered + page_size - 1) // page_size)
                cur_page = int(st.session_state.get("cm_page_num", 1) or 1)
                cur_page = min(max(cur_page, 1), total_pages)
                st.session_state["cm_page_num"] = cur_page
                start_idx = (cur_page - 1) * page_size
                end_idx = min(start_idx + page_size, total_filtered)
                page_cases = filtered_cases[start_idx:end_idx]
                page_case_ids = [c["case_id"] for c in page_cases]

                st.caption(
                    f"Showing **{start_idx + 1}–{end_idx}** of **{total_filtered}** matching cases."
                )
                history_df = pd.DataFrame(
                    [
                        {
                            "Case ID": c["case_id"],
                            "Email Subject": str(c.get("email_subject") or "").strip() or c["filename"],
                            "Sender": c.get("sender") or "N/A",
                            "Verdict": [c["verdict"]],
                            "Risk Priority": [c["priority"]],
                            "Status": _case_status_label(c["verdict"], c.get("case_status")),
                            "Risk Score": int(c["risk_score"] or 0),
                            "Created Date": c["created_at"],
                            "Assigned Analyst": str(c.get("assigned_analyst") or "").strip() or c.get("analyst") or "N/A",
                            "Action": ":material/visibility: Inspect",
                        }
                        for c in page_cases
                    ]
                )
                history_df["Created Date"] = pd.to_datetime(
                    history_df["Created Date"], utc=True, errors="coerce"
                )
                st.dataframe(
                    history_df,
                    column_config={
                        "Case ID": st.column_config.TextColumn("Case ID", pinned=True),
                        "Verdict": st.column_config.MultiselectColumn(
                            "Verdict",
                            options=list(VALID_VERDICTS),
                            color=["#64748B", "#22C55E", "#F59E0B", "#EF4444", "#38BDF8"],
                        ),
                        "Risk Priority": st.column_config.MultiselectColumn(
                            "Risk Priority",
                            options=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                            color=["#22C55E", "#F59E0B", "#F97316", "#EF4444"],
                        ),
                        "Risk Score": st.column_config.ProgressColumn(
                            "Risk Score", min_value=0, max_value=100, format="%d/100"
                        ),
                        "Created Date": st.column_config.DatetimeColumn(
                            "Created Date", format="YYYY-MM-DD HH:mm"
                        ),
                        "Action": st.column_config.ButtonColumn(
                            "Action",
                            key="cm_table_action",
                            on_click=_select_cm_case_from_table,
                            args=(page_case_ids,),
                        ),
                    },
                    hide_index=True,
                    alt="Filtered and paginated table of persisted phishing investigation cases",
                )

                if total_pages > 1:
                    pg1, pg2, pg3 = st.columns([1, 2, 1], vertical_alignment="center")
                    if pg1.button("Previous", key="cm_prev_page", disabled=cur_page <= 1, width="stretch"):
                        st.session_state["cm_page_num"] = cur_page - 1
                        st.rerun()
                    pg2.caption(f"Page **{cur_page}** of **{total_pages}**")
                    if pg3.button("Next", key="cm_next_page", disabled=cur_page >= total_pages, width="stretch"):
                        st.session_state["cm_page_num"] = cur_page + 1
                        st.rerun()
            else:
                st.info(
                    "No cases match the current search and filter criteria. Click **Reset filters** to view all cases.",
                    title="No matching cases",
                )

        # Case Detail View (Inspector & Analyst Actions)
        case_options = [c["case_id"] for c in (filtered_cases or all_cases)]
        case_labels = {
            c["case_id"]: f"{c['case_id']} — {c['filename']} ({c['verdict']}, {c['risk_score']}/100)"
            for c in all_cases
        }
        if st.session_state.selected_case_id not in case_options:
            st.session_state.selected_case_id = case_options[0]

        with st.card("Case detail view", icon=":material/manage_search:"):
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
                att_list = att_info.get("attachments", [])
                url_items = report.get("url_analysis", [])
                case_status = _case_status_label(case_record["verdict"], case_record.get("case_status"))
                case_subject = str(case_record.get("email_subject") or headers.get("subject") or "No subject header")
                case_assignee = str(case_record.get("assigned_analyst") or case_record.get("analyst") or "N/A")
                domain_intel = report.get("domain_intel") or {}

                # Case Overview & Analyst Actions side by side
                ov_col, act_col = st.columns([3, 2], vertical_alignment="top")
                with ov_col:
                    with st.container(border=True):
                        st.markdown(
                            f"{_verdict_badge_md(case_record['verdict'])} &nbsp; "
                            f"{_priority_badge_md(case_record['priority'])} &nbsp; "
                            f":blue-badge[:material/flag: Status: {case_status}]"
                        )
                        st.progress(min(max(int(case_record["risk_score"] or 0), 0), 100) / 100)
                        cm1, cm2, cm3, cm4 = st.columns(4)
                        cm1.metric("Risk score", f"{case_record['risk_score']}/100", border=True)
                        cm2.metric("Priority", case_record["priority"], border=True)
                        cm3.metric("URLs", len(iocs.get("urls", [])), border=True)
                        cm4.metric("Attachments", att_info.get("total_attachments", 0), border=True)

                        st.table(
                            {
                                ":material/folder: Case ID": str(case_record["case_id"]),
                                ":material/description: Email file": str(case_record["filename"]),
                                ":material/subject: Subject": case_subject,
                                ":material/mail: Sender": str(case_record.get("sender") or headers.get("sender") or "N/A"),
                                ":material/calendar_today: Created (UTC)": str(case_record.get("created_at") or "N/A"),
                                ":material/update: Last updated (UTC)": str(case_record.get("updated_at") or "N/A"),
                                ":material/assignment_ind: Assigned analyst": case_assignee,
                                ":material/fingerprint: Email SHA-256": f"{str(case_record.get('email_sha256') or '')[:24]}...",
                                ":material/radar: External intel": "Enabled" if case_record.get("external_intel_enabled") else "Offline static mode",
                            },
                            border="horizontal",
                        )

                with act_col:
                    with st.container(border=True):
                        st.markdown("**:material/gavel: Analyst actions**")
                        st.caption(
                            "Risk score is automated triage guidance only. Final verdict belongs to the analyst."
                        )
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

                        if has_permission(auth_ctx.role, "update_verdict"):
                            with st.expander("Workflow status & assignee", icon=":material/assignment_ind:", expanded=False):
                                st_idx = (
                                    VALID_CASE_STATUSES.index(case_status)
                                    if case_status in VALID_CASE_STATUSES
                                    else 0
                                )
                                wf_status = st.selectbox(
                                    "Workflow status",
                                    options=list(VALID_CASE_STATUSES),
                                    index=st_idx,
                                    key=f"wf_status_{selected_id}",
                                )
                                wf_assignee = st.text_input(
                                    "Assigned analyst",
                                    value=case_assignee if case_assignee != "N/A" else current_analyst,
                                    max_chars=120,
                                    key=f"wf_assignee_{selected_id}",
                                )
                                if st.button(
                                    "Save workflow",
                                    key=f"wf_save_{selected_id}",
                                    icon=":material/check:",
                                    width="stretch",
                                ):
                                    try:
                                        update_case_workflow(
                                            case_id=selected_id,
                                            case_status=wf_status,
                                            assigned_analyst=wf_assignee,
                                            organization_id=active_org_id,
                                            auth_context=auth_ctx,
                                            db_path=active_db_path,
                                        )
                                        st.cache_data.clear()
                                        st.success(f"Updated workflow to '{wf_status}' for {selected_id}.")
                                        st.rerun()
                                    except (AuthorizationError, ValueError) as wf_err:
                                        st.error(str(wf_err), title="Workflow update failed")

                        if has_permission(auth_ctx.role, "export_reports"):
                            st.markdown("**Export case report**")
                            structured_cm = build_structured_report(
                                case_record,
                                db_path=active_db_path,
                                organization_id=active_org_id,
                                auth_context=auth_ctx,
                            )
                            ce1, ce2, ce3 = st.columns(3)
                            ce1.download_button(
                                "JSON",
                                data=json.dumps(structured_cm, indent=4),
                                file_name=f"{selected_id}_soc_report.json",
                                mime="application/json",
                                icon=":material/download:",
                                width="stretch",
                                key=f"cm_export_json_{selected_id}",
                                on_click=_audit_export,
                                args=(auth_ctx, active_db_key, "report_exported", "case", selected_id),
                            )
                            ce2.download_button(
                                "HTML",
                                data=_build_printable_html_report(case_record, structured_cm),
                                file_name=f"{selected_id}_report.html",
                                mime="text/html",
                                icon=":material/print:",
                                width="stretch",
                                key=f"cm_export_html_{selected_id}",
                                on_click=_audit_export,
                                args=(auth_ctx, active_db_key, "html_report_exported", "case", selected_id),
                            )
                            ce3.download_button(
                                "Markdown",
                                data=_build_markdown_report(case_record, structured_cm),
                                file_name=f"{selected_id}_report.md",
                                mime="text/markdown",
                                icon=":material/description:",
                                width="stretch",
                                key=f"cm_export_md_{selected_id}",
                                on_click=_audit_export,
                                args=(auth_ctx, active_db_key, "markdown_report_exported", "case", selected_id),
                            )

                # Tabbed Case Detail Evidence (6 tabs: preserves >= 5 tabs check)
                case_corr = cached_correlate_iocs(
                    active_db_key, active_org_id, active_role_key, auth_ctx, case_id=selected_id
                )
                ioc_total_case = (
                    len(iocs.get("urls", []))
                    + len(iocs.get("domains", []))
                    + len(iocs.get("ip_addresses", []))
                    + len(iocs.get("email_addresses", []))
                    + len(iocs.get("sha256_hashes", []))
                )
                tab_find, tab_urls, tab_att, tab_iocs, tab_chk, tab_hist = st.tabs(
                    [
                        ":material/fact_check: Findings & headers",
                        f":material/link: URLs & intel ({len(url_items)})",
                        f":material/attach_file: Attachments ({len(att_list)})",
                        f":material/fingerprint: IOC summary ({ioc_total_case})",
                        ":material/checklist: Checklist",
                        ":material/history: History",
                    ]
                )

                with tab_find:
                    auth = headers.get("authentication", {})
                    st.markdown(
                        f"{_auth_badge_md('SPF', auth.get('spf'))} &nbsp; "
                        f"{_auth_badge_md('DKIM', auth.get('dkim'))} &nbsp; "
                        f"{_auth_badge_md('DMARC', auth.get('dmarc'))}"
                    )
                    st.table(
                        {
                            ":material/mail: From": str(headers.get("sender") or "N/A"),
                            ":material/domain: From domain": str(headers.get("from_domain") or "N/A"),
                            ":material/route: Return-Path domain": str(headers.get("return_path_domain") or "N/A"),
                            ":material/radar: Sender domain intel": str(domain_intel.get("status") or "not_requested"),
                        },
                        border="horizontal",
                    )
                    reasons = risk.get("reasons", [])
                    if reasons:
                        for reason in reasons:
                            st.warning(reason, icon=":material/warning:")
                    else:
                        st.success("No configured risk indicators detected.", icon=":material/check_circle:")

                    with st.expander("Raw extracted headers & Received hops (plain text, safe)", icon=":material/code:"):
                        received_hops = headers.get("received_headers", [])
                        header_lines = [
                            f"Message-ID: {headers.get('message_id') or 'N/A'}",
                            f"From: {headers.get('sender') or 'N/A'}",
                            f"From-Domain: {headers.get('from_domain') or 'N/A'}",
                            f"Return-Path: {headers.get('return_path') or 'N/A'}",
                            f"Return-Path-Domain: {headers.get('return_path_domain') or 'N/A'}",
                            f"SPF: {', '.join(auth.get('spf') or ['none'])}",
                            f"DKIM: {', '.join(auth.get('dkim') or ['none'])}",
                            f"DMARC: {', '.join(auth.get('dmarc') or ['none'])}",
                        ]
                        st.code("\n".join(header_lines), language="text")
                        if received_hops:
                            hop_text = "\n\n".join(
                                f"--- Hop {idx + 1} ---\n{hop}" for idx, hop in enumerate(received_hops)
                            )
                            st.code(hop_text, language="text")
                        else:
                            st.caption("No Received headers recorded in this email.")
                        obs = headers.get("observations", [])
                        if obs:
                            st.markdown("**Parser observations**")
                            for item in obs:
                                st.caption(f"• {item}")

                with tab_urls:
                    if url_items:
                        url_rows = [
                            {
                                "Defanged URL": item.get("static_analysis", {}).get("defanged_url", ""),
                                "Domain": item.get("static_analysis", {}).get("registered_domain", ""),
                                "Findings": ", ".join(item.get("static_analysis", {}).get("findings", []))
                                or "None",
                                "VirusTotal": _format_vt_summary(item.get("virustotal")),
                                "URLScan": _format_urlscan_summary(item.get("urlscan")),
                            }
                            for item in url_items
                        ]
                        st.dataframe(
                            pd.DataFrame(url_rows),
                            hide_index=True,
                            alt="Defanged URL analysis and threat intelligence status for this case",
                        )
                        defanged_lines = [r["Defanged URL"] for r in url_rows if r["Defanged URL"]]
                        with st.expander("Copy-ready defanged URLs", icon=":material/content_copy:"):
                            st.code("\n".join(defanged_lines), language="text")
                    else:
                        st.caption("No URLs extracted from this email.")

                with tab_att:
                    if att_list:
                        att_rows = [
                            {
                                "Filename": att.get("filename", ""),
                                "Magic-Byte Type": att.get("actual_file_type", ""),
                                "Size": _format_file_size(att.get("size_bytes", 0)),
                                "SHA-256": att.get("sha256", ""),
                                "Findings": ", ".join(att.get("findings", [])) or "None",
                                "VirusTotal": _format_vt_summary(att.get("virustotal")),
                            }
                            for att in att_list
                        ]
                        st.dataframe(
                            pd.DataFrame(att_rows),
                            hide_index=True,
                            alt="Static attachment metadata, SHA-256 hashes, and VirusTotal status",
                        )
                        sha_lines = [f"{a['Filename']}: {a['SHA-256']}" for a in att_rows if a["SHA-256"]]
                        with st.expander("Copy-ready SHA-256 hashes", icon=":material/content_copy:"):
                            st.code("\n".join(sha_lines), language="text")
                    else:
                        st.caption("No file attachments present in this email.")

                with tab_iocs:
                    im1, im2, im3, im4, im5 = st.columns(5)
                    im1.metric("IPs", len(iocs.get("ip_addresses", [])), border=True)
                    im2.metric("Domains", len(iocs.get("domains", [])), border=True)
                    im3.metric("URLs", len(iocs.get("urls", [])), border=True)
                    im4.metric("Emails", len(iocs.get("email_addresses", [])), border=True)
                    im5.metric("SHA-256", len(iocs.get("sha256_hashes", [])), border=True)

                    summary_ioc_lines: list[str] = []
                    for i_type in ("ip_addresses", "domains", "urls", "email_addresses", "sha256_hashes"):
                        for val in iocs.get(i_type, []):
                            summary_ioc_lines.append(f"[{i_type}] {_defang_ioc(i_type, val)}")
                    if summary_ioc_lines:
                        with st.expander("Copy-ready defanged IOC summary", icon=":material/content_copy:", expanded=True):
                            st.code("\n".join(summary_ioc_lines), language="text")
                    else:
                        st.caption("No IOCs recorded for this case.")

                    if case_corr:
                        st.markdown("**Cross-case correlations**")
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
                            column_config={
                                "Shared Cases": st.column_config.NumberColumn("Shared Cases", format="%d"),
                            },
                            hide_index=True,
                            alt="Indicators shared across multiple investigated cases",
                        )
                        st.caption(
                            "Shared indicators across emails are supporting correlation evidence, not definitive attribution."
                        )

                with tab_chk:
                    case_auth = headers.get("authentication", {})
                    has_auth = any(bool(v) for v in case_auth.values())
                    checklist_items = [
                        ("sender", "Verify sender address and Return-Path alignment", bool(headers.get("sender"))),
                        ("auth", "Review SPF, DKIM, and DMARC authentication results", has_auth),
                        ("urls", "Inspect all extracted URLs (defanged) and redirect hints", len(url_items) > 0),
                        ("attachments", "Review attachment file types and SHA-256 hashes", len(att_list) > 0),
                        ("iocs", "Correlate IOCs across previous organization cases", len(case_corr) > 0),
                        (
                            "verdict",
                            "Assign and record final analyst verdict",
                            case_record["verdict"] != "Pending analyst review",
                        ),
                    ]
                    completed_count = 0
                    for item_id, label, default_done in checklist_items:
                        checked = st.checkbox(
                            label,
                            value=default_done,
                            key=f"chk_{selected_id}_{item_id}",
                        )
                        if checked:
                            completed_count += 1
                    st.progress(completed_count / len(checklist_items))
                    st.caption(
                        f"{completed_count} / {len(checklist_items)} triage checks ticked (auto-checked items reflect parser evidence; checklist state stays in this browser session)."
                    )

                with tab_hist:
                    meta_hist = report.get("case_metadata") or {}
                    st.caption(
                        f"Case created: `{case_record.get('created_at') or 'N/A'}` · "
                        f"Last updated: `{case_record.get('updated_at') or 'N/A'}` · "
                        f"Last reviewed by: `{meta_hist.get('last_reviewed_by') or case_record.get('analyst') or 'N/A'}`"
                    )
                    if has_permission(auth_ctx.role, "view_audit_logs"):
                        try:
                            org_logs = list_audit_logs_authorized(
                                auth_ctx, limit=300, db_path=active_db_path
                            )
                            case_logs = [
                                r for r in org_logs if str(r.get("resource_id") or "") == selected_id
                            ]
                        except AuthorizationError:
                            case_logs = []
                        if case_logs:
                            hist_df = pd.DataFrame(
                                [
                                    {
                                        "Timestamp (UTC)": r["created_at"],
                                        "Action": r["action"],
                                        "Actor": r["actor_email"],
                                        "Outcome": [r["outcome"]],
                                        "Details": json.dumps(r.get("details") or {}),
                                    }
                                    for r in case_logs
                                ]
                            )
                            hist_df["Timestamp (UTC)"] = pd.to_datetime(
                                hist_df["Timestamp (UTC)"], utc=True, errors="coerce"
                            )
                            st.dataframe(
                                hist_df,
                                column_config={
                                    "Timestamp (UTC)": st.column_config.DatetimeColumn(
                                        "Timestamp (UTC)", format="YYYY-MM-DD HH:mm:ss"
                                    ),
                                    "Outcome": st.column_config.MultiselectColumn(
                                        "Outcome",
                                        options=["success", "denied"],
                                        color=["#22C55E", "#EF4444"],
                                    ),
                                },
                                hide_index=True,
                                alt="Organization-scoped audit trail entries associated with this case",
                            )
                        else:
                            st.info("No audit log entries recorded for this case yet.", title="No history entries")
                    else:
                        st.info(
                            "Full audit trail records require administrator access (`view_audit_logs`). "
                            "Case creation and last-review timestamps are shown above.",
                            title="Audit log access restricted",
                        )


# -----------------------------
# EMAIL INVESTIGATION PAGE
# -----------------------------
elif page == "Email Investigation":
    if not has_permission(auth_ctx.role, "investigate_email"):
        st.header("Email investigation", icon=":material/search:", anchor=False)
        st.error("Your role does not permit email uploads or new investigations.", title="Access denied")
        st.stop()

    org_intel_permitted = auth_ctx.allow_external_intel
    last_report = st.session_state.get("last_investigation_report")
    uploader_nonce = int(st.session_state.get("eml_uploader_nonce", 0))
    uploader_key = "eml_uploader" if uploader_nonce == 0 else f"eml_uploader_{uploader_nonce}"

    # Investigation Header
    hdr_left, hdr_right = st.columns([3.2, 1], vertical_alignment="center")
    with hdr_left:
        st.header("Email investigation", icon=":material/search:", anchor=False)
        st.caption(
            "Professional static phishing triage workspace. Emails are parsed in isolated temporary storage and never executed."
        )
    with hdr_right:
        st.button(
            "New investigation",
            key="new_investigation_btn",
            icon=":material/restart_alt:",
            width="stretch",
            help="Clear the current upload and analysis results to start a new triage",
            on_click=_reset_email_investigation,
        )

    intel_badge = (
        ":green-badge[:material/verified_user: External intel allowed]"
        if org_intel_permitted
        else ":gray-badge[:material/shield: Offline policy enforced]"
    )
    status_badge = (
        ":green-badge[:material/task_alt: Analysis complete]"
        if last_report
        else ":blue-badge[:material/upload_file: Ready for upload]"
    )
    st.markdown(
        f":blue-badge[:material/corporate_fare: {auth_ctx.organization_name}] &nbsp; {intel_badge} &nbsp; {status_badge}"
    )

    # Email Submission Area
    with st.card("Email submission", icon=":material/upload_file:"):
        st.caption(
            "Drag and drop or browse a suspicious `.eml` file (maximum **10 MB**). "
            "Attachments are hashed in memory only and raw uploads are never retained."
        )
        uploaded_file = st.file_uploader(
            "Upload a suspicious email (.eml, max 10 MB)",
            type=["eml"],
            key=uploader_key,
            help="Emails are parsed in temporary isolated storage and never executed.",
        )

        client_size_ok = True
        if uploaded_file is not None:
            file_bytes_len = len(uploaded_file.getvalue())
            file_ext_ok = Path(uploaded_file.name or "").suffix.lower() == ".eml"
            file_non_empty = file_bytes_len > 0
            file_within_cap = file_bytes_len <= 10 * 1024 * 1024
            client_size_ok = file_ext_ok and file_non_empty and file_within_cap

            meta_cols = st.columns([2.2, 1, 1.2], vertical_alignment="center")
            meta_cols[0].caption(f"**Selected file:** `{Path(uploaded_file.name).name}`")
            meta_cols[1].caption(f"**Size:** `{_format_file_size(file_bytes_len)}`")
            if client_size_ok:
                meta_cols[2].markdown(":green-badge[:material/check_circle: Ready to validate]")
            else:
                meta_cols[2].markdown(":red-badge[:material/error: Invalid file]")
                if not file_ext_ok:
                    st.error("Only `.eml` email files are accepted.", title="Unsupported file type")
                elif not file_non_empty:
                    st.error("Uploaded file is empty (0 bytes).", title="Empty upload")
                elif not file_within_cap:
                    st.error("File exceeds the 10 MB upload limit.", title="File too large")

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

        can_start = (
            uploaded_file is not None
            and client_size_ok
            and (not (use_apis and org_intel_permitted) or confirm_disclosure)
        )
        btn_col, hint_col = st.columns([1.2, 2.8], vertical_alignment="center")
        with btn_col:
            analyze_clicked = st.button(
                "Analyze Email",
                type="primary",
                icon=":material/play_arrow:",
                disabled=not can_start,
                width="stretch",
                key="start_investigation_btn",
            )
        with hint_col:
            if uploaded_file is None:
                st.caption("Upload a `.eml` file to enable analysis.")
            elif use_apis and org_intel_permitted and not confirm_disclosure:
                st.caption("Confirm third-party indicator disclosure above to proceed.")
            elif not client_size_ok:
                st.caption("Resolve the file validation issue above before analyzing.")
            else:
                st.caption("Server-side validation, static parsing, IOC extraction, and case persistence will run on submit.")

    if analyze_clicked and uploaded_file is not None:
        try:
            raw_bytes = uploaded_file.getvalue()
            validation = validate_uploaded_eml(
                filename=uploaded_file.name,
                raw_bytes=raw_bytes,
                mime_type=getattr(uploaded_file, "type", ""),
            )

            with st.spinner("Validating file, parsing headers, inspecting URLs & attachments..."):
                with tempfile.TemporaryDirectory() as temp_dir:
                    temp_path = Path(temp_dir) / "uploaded_email.eml"
                    temp_path.write_bytes(raw_bytes)
                    report = run_triage_authorized(
                        str(temp_path),
                        auth_context=auth_ctx,
                        use_apis=use_apis and org_intel_permitted,
                        db_path=active_db_path,
                    )

            intel_actually_used = (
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
            st.session_state["last_investigation_file_meta"] = {
                "safe_filename": validation["safe_filename"],
                "email_sha256": validation["email_sha256"],
                "size_bytes": len(raw_bytes),
                "external_intel_enabled": intel_actually_used,
            }
            st.cache_data.clear()
            last_report = report
            st.success(
                f"Investigation saved under {case_id}. Review detailed findings across the tabs below or open the Dashboard."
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

    # Empty State when no investigation results are loaded yet
    if not last_report:
        with st.card("What this workspace inspects", icon=":material/fact_check:"):
            st.caption(
                "No email analyzed in the current session yet. Upload a `.eml` sample above to populate all five analyst views:"
            )
            e1, e2, e3, e4, e5 = st.columns(5)
            with e1.container(border=True):
                st.markdown("**:material/mail: Overview**")
                st.caption("Sender, Return-Path, Message-ID & auth summary")
            with e2.container(border=True):
                st.markdown("**:material/dns: Headers**")
                st.caption("SPF, DKIM, DMARC chips & Received hops")
            with e3.container(border=True):
                st.markdown("**:material/domain: Sender**")
                st.caption("Domain alignment & VirusTotal reputation")
            with e4.container(border=True):
                st.markdown("**:material/link: URLs**")
                st.caption("Defanged links, VT/URLScan & private submit")
            with e5.container(border=True):
                st.markdown("**:material/attach_file: Attachments**")
                st.caption("Magic-byte type, SHA-256 & VT hash check")
    else:
        summary_risk = last_report.get("risk_assessment", {})
        summary_hdrs = last_report.get("header_analysis", {})
        summary_auth = summary_hdrs.get("authentication", {})
        summary_domain_intel = last_report.get("domain_intel", {})
        summary_iocs = last_report.get("ioc_results", {})
        summary_urls = last_report.get("url_analysis", [])
        summary_atts = last_report.get("attachment_analysis", {}).get("attachments", [])
        summary_warnings = last_report.get("warnings", [])
        summary_score = int(summary_risk.get("risk_score", 0) or 0)
        summary_prio = str(summary_risk.get("priority", "LOW") or "LOW")
        reasons = summary_risk.get("reasons", [])

        saved_case = str(st.session_state.get("selected_case_id") or "Pending")
        saved_record = (
            cached_get_case(saved_case, active_db_key, active_org_id, active_role_key, auth_ctx)
            if saved_case != "Pending"
            else None
        )
        file_meta = st.session_state.get("last_investigation_file_meta") or {}
        current_verdict = (
            str(saved_record.get("verdict") or "Pending analyst review")
            if saved_record
            else str(summary_risk.get("verdict") or "Pending analyst review")
        )

        # Risk Assessment Summary Card (clearly separates automated score from analyst verdict)
        with st.card("Risk assessment & analyst verdict", icon=":material/security:"):
            ra_left, ra_right = st.columns([1.45, 1.0], vertical_alignment="top")
            with ra_left:
                st.markdown(
                    f"**Automated assessment:** {_priority_badge_md(summary_prio)} &nbsp; "
                    f"**Analyst verdict:** {_verdict_badge_md(current_verdict)}"
                )
                st.progress(min(max(summary_score, 0), 100) / 100)
                rm1, rm2, rm3, rm4 = st.columns(4)
                rm1.metric("Risk score", f"{summary_score}/100", border=True, help="Heuristic automated triage score (0–100).")
                rm2.metric("Priority", summary_prio, border=True, help="Derived from risk score thresholds.")
                rm3.metric("URLs", len(summary_urls), border=True)
                rm4.metric("Attachments", len(summary_atts), border=True)
                st.caption(
                    "Automated risk scores are triage signals only — never a confirmed malicious verdict. "
                    "Assign the final verdict after reviewing headers, URLs, attachments, and threat intel."
                )
                if reasons:
                    st.markdown("**Findings contributing to the risk score**")
                    for reason in reasons:
                        st.warning(reason, icon=":material/warning:")
                else:
                    st.success("No configured risk indicators contributed to the score.", icon=":material/check_circle:")

            with ra_right:
                with st.container(border=True):
                    st.markdown("**:material/gavel: Analyst decision**")
                    st.caption(f"Case reference: `{saved_case}`")
                    if saved_case != "Pending" and has_permission(auth_ctx.role, "update_verdict"):
                        v_idx = VALID_VERDICTS.index(current_verdict) if current_verdict in VALID_VERDICTS else 0
                        with st.form("quick_verdict_form", border=False):
                            quick_verdict = st.selectbox(
                                "Quick analyst verdict",
                                options=list(VALID_VERDICTS),
                                index=v_idx,
                                key="quick_verdict_select",
                            )
                            quick_save = st.form_submit_button(
                                "Save verdict",
                                type="primary",
                                icon=":material/save:",
                                width="stretch",
                            )
                        if quick_save:
                            try:
                                updated = update_case_verdict(
                                    case_id=saved_case,
                                    verdict=quick_verdict,
                                    analyst_notes=(saved_record.get("analyst_notes", "") if saved_record else ""),
                                    analyst=current_analyst,
                                    organization_id=active_org_id,
                                    reviewer_user_id=auth_ctx.user_id,
                                    auth_context=auth_ctx,
                                )
                                if updated:
                                    st.cache_data.clear()
                                    st.success(f"Saved verdict '{quick_verdict}' for {saved_case}.")
                                    st.rerun()
                            except AuthorizationError as auth_err:
                                st.error(str(auth_err), title="Access denied")
                            except Exception:
                                logger.exception("Quick verdict update failed for case_id=%s", saved_case)
                                st.error("Could not save verdict due to a database error.", title="Database error")
                    else:
                        st.metric("Current verdict", current_verdict, border=True)

                    if saved_case != "Pending":
                        st.button(
                            "Review in Dashboard",
                            key="jump_to_dashboard_btn",
                            icon=":material/dashboard:",
                            width="stretch",
                            on_click=_navigate_to_case,
                            args=(saved_case,),
                        )

        if summary_warnings:
            with st.expander(f"Pipeline warnings ({len(summary_warnings)})", icon=":material/warning:", expanded=True):
                for warn_msg in summary_warnings:
                    st.warning(warn_msg, icon=":material/info:")

        # Five Organized Investigation Result Tabs
        tab_ov, tab_hdr, tab_snd, tab_url, tab_att = st.tabs(
            [
                ":material/mail: Email overview",
                ":material/dns: Header analysis",
                ":material/domain: Sender analysis",
                f":material/link: URL analysis ({len(summary_urls)})",
                f":material/attach_file: Attachment analysis ({len(summary_atts)})",
            ]
        )

        # Tab 1: Email Overview
        with tab_ov:
            with st.card("Message metadata & authentication overview", icon=":material/mail:"):
                st.markdown(
                    f"{_auth_badge_md('SPF', summary_auth.get('spf'))} &nbsp; "
                    f"{_auth_badge_md('DKIM', summary_auth.get('dkim'))} &nbsp; "
                    f"{_auth_badge_md('DMARC', summary_auth.get('dmarc'))}"
                )
                not_extracted = "Not extracted by current header analyzer"
                st.table(
                    {
                        ":material/folder: Case ID": saved_case,
                        ":material/description: File name": str(
                            file_meta.get("safe_filename")
                            or (saved_record.get("filename") if saved_record else None)
                            or last_report.get("email_file")
                            or "N/A"
                        ),
                        ":material/fingerprint: Email SHA-256": str(
                            file_meta.get("email_sha256")
                            or (saved_record.get("email_sha256") if saved_record else None)
                            or "N/A"
                        ),
                        ":material/mail: Sender (From)": str(summary_hdrs.get("sender") or "N/A"),
                        ":material/person: Recipient (To)": str(summary_hdrs.get("recipient") or not_extracted),
                        ":material/subject: Subject": str(summary_hdrs.get("subject") or not_extracted),
                        ":material/calendar_today: Date": str(summary_hdrs.get("date") or not_extracted),
                        ":material/reply: Reply-To": str(summary_hdrs.get("reply_to") or not_extracted),
                        ":material/route: Return-Path": str(summary_hdrs.get("return_path") or "N/A"),
                        ":material/tag: Message-ID": str(summary_hdrs.get("message_id") or "N/A"),
                    },
                    border="horizontal",
                )
                st.caption(
                    "Note: The active `src/header_analyzer.py` pipeline extracts From, Return-Path, Message-ID, "
                    "Received hops, and Authentication-Results. Fields not emitted by it are labeled transparently above."
                )

            with st.card("Extracted IOC snapshot", icon=":material/fingerprint:"):
                ic1, ic2, ic3, ic4, ic5 = st.columns(5)
                ic1.metric("URLs", len(summary_iocs.get("urls", [])), border=True)
                ic2.metric("Domains", len(summary_iocs.get("domains", [])), border=True)
                ic3.metric("IPv4 addresses", len(summary_iocs.get("ip_addresses", [])), border=True)
                ic4.metric("Email addresses", len(summary_iocs.get("email_addresses", [])), border=True)
                ic5.metric("SHA-256 hashes", len(summary_iocs.get("sha256_hashes", [])), border=True)

        # Tab 2: Header Analysis
        with tab_hdr:
            received_hops = summary_hdrs.get("received_headers", []) or []
            observations = summary_hdrs.get("observations", []) or []
            with st.card("Authentication checks & observations", icon=":material/verified_user:"):
                a1, a2, a3 = st.columns(3)
                with a1:
                    st.markdown("**SPF**")
                    st.markdown(_auth_badge_md("SPF", summary_auth.get("spf")))
                with a2:
                    st.markdown("**DKIM**")
                    st.markdown(_auth_badge_md("DKIM", summary_auth.get("dkim")))
                with a3:
                    st.markdown("**DMARC**")
                    st.markdown(_auth_badge_md("DMARC", summary_auth.get("dmarc")))

                st.markdown("**Suspicious header indicators & observations**")
                if observations:
                    for obs_item in observations:
                        obs_low = str(obs_item).lower()
                        if "failure" in obs_low or "differ" in obs_low:
                            st.warning(obs_item, icon=":material/warning:")
                        else:
                            st.caption(f"• {obs_item}")
                else:
                    st.success("No suspicious header observations reported.", icon=":material/check_circle:")

            with st.card(f"Received routing hops ({len(received_hops)})", icon=":material/route:"):
                if received_hops:
                    hop_text = "\n\n".join(
                        f"--- Hop {idx + 1} ---\n{hop}" for idx, hop in enumerate(received_hops)
                    )
                    st.code(hop_text, language="text")
                else:
                    st.info("No Received headers were recorded in this email.", title="No routing hops found")

            with st.expander("Raw extracted header summary (plain text, safe)", icon=":material/code:"):
                raw_lines = [
                    f"Message-ID: {summary_hdrs.get('message_id') or 'N/A'}",
                    f"From: {summary_hdrs.get('sender') or 'N/A'}",
                    f"From-Domain: {summary_hdrs.get('from_domain') or 'N/A'}",
                    f"Return-Path: {summary_hdrs.get('return_path') or 'N/A'}",
                    f"Return-Path-Domain: {summary_hdrs.get('return_path_domain') or 'N/A'}",
                    f"SPF: {', '.join(summary_auth.get('spf') or ['none'])}",
                    f"DKIM: {', '.join(summary_auth.get('dkim') or ['none'])}",
                    f"DMARC: {', '.join(summary_auth.get('dmarc') or ['none'])}",
                ]
                st.code("\n".join(raw_lines), language="text")

        # Tab 3: Sender Analysis
        with tab_snd:
            from_domain = str(summary_hdrs.get("from_domain") or "").strip()
            rp_domain = str(summary_hdrs.get("return_path_domain") or "").strip()
            with st.card("Sender domain alignment", icon=":material/domain:"):
                sd1, sd2, sd3 = st.columns(3)
                sd1.metric("From domain", from_domain or "N/A", border=True)
                sd2.metric("Return-Path domain", rp_domain or "N/A", border=True)
                if from_domain and rp_domain:
                    if from_domain.lower() == rp_domain.lower():
                        sd3.metric("Alignment", "Aligned", border=True)
                        st.success("From domain and Return-Path domain match.", icon=":material/check_circle:")
                    else:
                        sd3.metric("Alignment", "Mismatch", border=True)
                        st.warning(
                            f"From domain (`{from_domain}`) differs from Return-Path domain (`{rp_domain}`). "
                            "Verify whether a legitimate third-party sender or spoofing is involved.",
                            icon=":material/warning:",
                        )
                else:
                    sd3.metric("Alignment", "Incomplete", border=True)
                    st.caption("Both From and Return-Path domains are required to evaluate alignment.")

            with st.card("Sender domain reputation (VirusTotal)", icon=":material/radar:"):
                di_status = str(summary_domain_intel.get("status") or "not_requested")
                if di_status == "success":
                    d_stats = summary_domain_intel.get("analysis_stats") or {}
                    dm1, dm2, dm3, dm4, dm5 = st.columns(5)
                    dm1.metric("Reputation", str(summary_domain_intel.get("reputation", "N/A")), border=True)
                    dm2.metric("Malicious", int(d_stats.get("malicious", 0) or 0), border=True)
                    dm3.metric("Suspicious", int(d_stats.get("suspicious", 0) or 0), border=True)
                    dm4.metric("Harmless", int(d_stats.get("harmless", 0) or 0), border=True)
                    dm5.metric("Undetected", int(d_stats.get("undetected", 0) or 0), border=True)
                    cats = summary_domain_intel.get("categories") or {}
                    if cats:
                        with st.expander("Vendor domain categories", icon=":material/category:"):
                            st.json(cats)
                elif di_status == "blocked_by_policy":
                    st.info(
                        summary_domain_intel.get("reason")
                        or "External domain reputation lookup blocked by organization policy.",
                        title="Blocked by policy",
                    )
                elif di_status in {"not_requested", "skipped"}:
                    st.caption(
                        summary_domain_intel.get("reason")
                        or "Offline static mode: no VirusTotal domain lookup was executed."
                    )
                else:
                    st.warning(
                        f"Domain lookup status: `{di_status}` — "
                        f"{summary_domain_intel.get('message') or summary_domain_intel.get('reason') or 'No report returned.'}",
                        icon=":material/info:",
                    )

        # Tab 4: URL Analysis
        with tab_url:
            flagged_url_cnt = sum(1 for u in summary_urls if (u.get("static_analysis") or {}).get("findings"))
            vt_mal_url_cnt = sum(
                1
                for u in summary_urls
                if int(((u.get("virustotal") or {}).get("analysis_stats") or {}).get("malicious", 0) or 0) > 0
            )
            us_mal_url_cnt = sum(
                1 for u in summary_urls if int((u.get("urlscan") or {}).get("malicious_hits", 0) or 0) > 0
            )
            um1, um2, um3, um4 = st.columns(4)
            um1.metric("Extracted URLs", len(summary_urls), border=True)
            um2.metric("Static findings", flagged_url_cnt, border=True)
            um3.metric("VT malicious hits", vt_mal_url_cnt, border=True)
            um4.metric("URLScan malicious hits", us_mal_url_cnt, border=True)

            if summary_urls:
                url_df = pd.DataFrame(
                    [
                        {
                            "Defanged URL": u.get("static_analysis", {}).get("defanged_url", ""),
                            "Domain": u.get("static_analysis", {}).get("registered_domain", ""),
                            "Scheme": str(u.get("static_analysis", {}).get("scheme", "")).upper(),
                            "Static Findings": ", ".join(u.get("static_analysis", {}).get("findings", [])) or "None",
                            "VirusTotal": _format_vt_summary(u.get("virustotal")),
                            "URLScan": _format_urlscan_summary(u.get("urlscan")),
                        }
                        for u in summary_urls
                    ]
                )
                st.dataframe(
                    url_df,
                    hide_index=True,
                    alt="Defanged URLs extracted during email triage with static and threat intel results",
                )

                defanged_url_lines = [
                    str(u.get("static_analysis", {}).get("defanged_url", ""))
                    for u in summary_urls
                    if u.get("static_analysis", {}).get("defanged_url")
                ]
                with st.expander("Copy-ready defanged URLs", icon=":material/content_copy:"):
                    st.caption("Safe non-clickable format for tickets, reports, and blocklists.")
                    st.code("\n".join(defanged_url_lines), language="text")

                with st.expander("Detailed URL threat intelligence", icon=":material/travel_explore:"):
                    for idx, u in enumerate(summary_urls, start=1):
                        sa = u.get("static_analysis", {})
                        st.markdown(f"**{idx}. `{sa.get('defanged_url', '')}`**")
                        st.caption(
                            f"Domain: `{sa.get('registered_domain', 'N/A')}` · "
                            f"VT: `{_format_vt_summary(u.get('virustotal'))}` · "
                            f"URLScan: `{_format_urlscan_summary(u.get('urlscan'))}`"
                        )
                        u_findings = sa.get("findings") or []
                        if u_findings:
                            st.caption("Findings: " + "; ".join(u_findings))
                        hist = (u.get("urlscan") or {}).get("historical_scans") or []
                        if hist:
                            st.dataframe(
                                pd.DataFrame(hist),
                                hide_index=True,
                                alt=f"Historical URLScan results for {sa.get('registered_domain', 'domain')}",
                            )
            else:
                st.info("No HTTP/HTTPS URLs were extracted from this email.", title="No URLs found")

            extracted_urls = summary_iocs.get("urls", [])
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

        # Tab 5: Attachment Analysis
        with tab_att:
            sig_mismatch_cnt = sum(
                1
                for a in summary_atts
                if any("extension does not match" in f.lower() for f in (a.get("findings") or []))
            )
            double_ext_cnt = sum(
                1
                for a in summary_atts
                if any("multiple filename extensions" in f.lower() for f in (a.get("findings") or []))
            )
            exec_cnt = sum(
                1
                for a in summary_atts
                if any("executable file detected" in f.lower() for f in (a.get("findings") or []))
            )
            am1, am2, am3, am4 = st.columns(4)
            am1.metric("Attachments", len(summary_atts), border=True)
            am2.metric("Signature mismatches", sig_mismatch_cnt, border=True)
            am3.metric("Double extensions", double_ext_cnt, border=True)
            am4.metric("Executables", exec_cnt, border=True)

            st.caption(
                "Safety guarantee: attachments are inspected strictly in memory via magic bytes and SHA-256 hashing. "
                "Files are never executed or uploaded to VirusTotal."
            )
            if summary_atts:
                att_df = pd.DataFrame(
                    [
                        {
                            "Filename": a.get("filename", ""),
                            "Magic-Byte Type": a.get("actual_file_type", ""),
                            "Declared MIME": a.get("content_type", "N/A"),
                            "Size": _format_file_size(a.get("size_bytes", 0)),
                            "SHA-256": a.get("sha256", ""),
                            "Findings": ", ".join(a.get("findings", [])) or "None",
                            "VirusTotal": _format_vt_summary(a.get("virustotal")),
                        }
                        for a in summary_atts
                    ]
                )
                st.dataframe(
                    att_df,
                    hide_index=True,
                    alt="Static attachment inspection results with magic-byte validation, SHA-256, and VirusTotal status",
                )
                sha_lines = [
                    f"{a.get('filename', 'attachment')}: {a.get('sha256', '')}"
                    for a in summary_atts
                    if a.get("sha256")
                ]
                with st.expander("Copy-ready attachment SHA-256 hashes", icon=":material/content_copy:"):
                    st.code("\n".join(sha_lines), language="text")
            else:
                st.info("No file attachments were detected in this email.", title="No attachments found")

        # Investigation Summary & Report Exports
        rec_actions = _derive_recommended_actions(
            summary_hdrs,
            summary_urls,
            summary_atts,
            summary_domain_intel,
            summary_score,
            org_intel_permitted,
        )
        with st.card("Investigation summary & export", icon=":material/summarize:"):
            s_col1, s_col2 = st.columns([1.3, 1.2], vertical_alignment="top")
            with s_col1:
                st.markdown("**Key findings & suspicious indicators**")
                key_bullets: list[str] = [
                    f"Case reference: `{saved_case}` · Risk score: **{summary_score}/100 ({summary_prio})**",
                    f"Analyst verdict: **{current_verdict}**",
                    f"Suspicious indicators contributing to score: **{len(reasons)}**",
                    f"Extracted IOCs: **{len(summary_iocs.get('urls', []))}** URLs, "
                    f"**{len(summary_iocs.get('domains', []))}** domains, "
                    f"**{len(summary_iocs.get('ip_addresses', []))}** IPs, "
                    f"**{len(summary_iocs.get('sha256_hashes', []))}** SHA-256 hashes",
                ]
                for bullet in key_bullets:
                    st.markdown(f"- {bullet}")
            with s_col2:
                st.markdown("**Recommended investigation actions**")
                for action in rec_actions:
                    st.markdown(f"- {action}")

            if saved_record and has_permission(auth_ctx.role, "export_reports"):
                structured = build_structured_report(
                    saved_record,
                    db_path=active_db_path,
                    organization_id=active_org_id,
                    auth_context=auth_ctx,
                )
                ex1, ex2, ex3 = st.columns(3)
                ex1.download_button(
                    "Export JSON report",
                    data=json.dumps(structured, indent=4),
                    file_name=f"{saved_case}_soc_report.json",
                    mime="application/json",
                    icon=":material/download:",
                    width="stretch",
                    key="inv_export_json",
                    on_click=_audit_export,
                    args=(auth_ctx, active_db_key, "report_exported", "case", saved_case),
                )
                ex2.download_button(
                    "Export printable HTML",
                    data=_build_printable_html_report(saved_record, structured),
                    file_name=f"{saved_case}_report.html",
                    mime="text/html",
                    icon=":material/print:",
                    width="stretch",
                    key="inv_export_html",
                    on_click=_audit_export,
                    args=(auth_ctx, active_db_key, "html_report_exported", "case", saved_case),
                )
                ex3.download_button(
                    "Export Markdown",
                    data=_build_markdown_report(saved_record, structured),
                    file_name=f"{saved_case}_report.md",
                    mime="text/markdown",
                    icon=":material/description:",
                    width="stretch",
                    key="inv_export_md",
                    on_click=_audit_export,
                    args=(auth_ctx, active_db_key, "markdown_report_exported", "case", saved_case),
                )
            elif saved_record:
                st.caption("Report exports require the `export_reports` permission.")


# -----------------------------
# IOC TRACKER PAGE
# -----------------------------
elif page == "IOC Tracker":
    org_intel_permitted = auth_ctx.allow_external_intel
    ih_l, ih_r = st.columns([3.2, 1], vertical_alignment="center")
    with ih_l:
        st.header("IOC tracker", icon=":material/fingerprint:", anchor=False)
        st.caption("Track and investigate suspicious indicators across organization cases.")
    with ih_r:
        if st.button(
            "Refresh",
            key="ioc_refresh_btn",
            icon=":material/refresh:",
            width="stretch",
            help="Clear cached IOC queries and reload from the database (no external API calls)",
        ):
            st.cache_data.clear()
            st.rerun()

    intel_badge = (
        ":green-badge[:material/verified_user: External intel allowed]"
        if org_intel_permitted
        else ":gray-badge[:material/shield: Offline policy enforced]"
    )
    st.markdown(
        f":blue-badge[:material/corporate_fare: {auth_ctx.organization_name}] &nbsp; {intel_badge}"
    )

    all_cases = cached_list_cases(active_db_key, active_org_id, active_role_key, auth_ctx)

    if not all_cases:
        st.info(
            "No persisted investigations yet for this organization. Analyze a `.eml` file to extract and track IOCs.",
            title="No indicators recorded",
        )
    else:
        org_all_iocs = cached_list_iocs(active_db_key, active_org_id, active_role_key, auth_ctx)
        correlations = cached_correlate_iocs(
            active_db_key, active_org_id, active_role_key, auth_ctx
        )

        # Compute real unique IOC counts per category + first/last seen timestamps
        unique_ips = {r["ioc_value"] for r in org_all_iocs if r.get("ioc_type") == "ip_addresses"}
        unique_domains = {r["ioc_value"] for r in org_all_iocs if r.get("ioc_type") == "domains"}
        unique_urls = {r["ioc_value"] for r in org_all_iocs if r.get("ioc_type") == "urls"}
        unique_hashes = {r["ioc_value"] for r in org_all_iocs if r.get("ioc_type") == "sha256_hashes"}
        unique_emails = {r["ioc_value"] for r in org_all_iocs if r.get("ioc_type") == "email_addresses"}
        malicious_cnt = sum(
            1 for r in org_all_iocs if str(r.get("reputation") or "").lower() == "malicious"
        )

        first_seen_map: dict[tuple[str, str], str] = {}
        last_seen_map: dict[tuple[str, str], str] = {}
        for r in org_all_iocs:
            pair = (str(r.get("ioc_type") or ""), str(r.get("ioc_value") or ""))
            ts = str(r.get("investigated_at") or "").strip()
            if not ts:
                continue
            if pair not in first_seen_map or ts < first_seen_map[pair]:
                first_seen_map[pair] = ts
            if pair not in last_seen_map or ts > last_seen_map[pair]:
                last_seen_map[pair] = ts

        # 5 Required Organization-Scoped KPI Cards
        k1, k2, k3, k4, k5 = st.columns(5)
        k1.metric("Total IOCs", len(org_all_iocs), border=True, help="Total indicator occurrences across organization cases.")
        k2.metric("Unique IP Addresses", len(unique_ips), border=True)
        k3.metric("Unique Domains", len(unique_domains), border=True)
        k4.metric("Unique URLs", len(unique_urls), border=True)
        k5.metric("Unique File Hashes", len(unique_hashes), border=True)
        st.caption(
            f"Also tracked: **{len(unique_emails)}** unique email addresses · "
            f"**{malicious_cnt}** malicious-flagged records · "
            f"**{len(correlations)}** repeated indicators across cases."
        )

        # Search & Filters
        with st.card("Search & filter indicators", icon=":material/filter_list:"):
            case_filter_opts = ["All cases"] + [c["case_id"] for c in all_cases]
            type_filter_opts = [
                "All types",
                "ip_addresses",
                "domains",
                "urls",
                "sha256_hashes",
                "email_addresses",
            ]
            rep_filter_opts = ["All reputations", "malicious", "suspicious", "clean", "unknown"]

            f1, f2, f3 = st.columns([1.8, 1.1, 1.1])
            search_ioc = f1.text_input(
                "Search indicators",
                key="ioc_search_input",
                placeholder="Search IP, domain, URL, hash, email, or CASE-...",
            )
            case_filter = f2.selectbox("Associated case", case_filter_opts, key="ioc_case_filter")
            type_filter = f3.selectbox("IOC type", type_filter_opts, key="ioc_type_filter")

            f4, f5, f6 = st.columns([1.2, 1.2, 0.8])
            rep_filter = f4.selectbox("Reputation / severity", rep_filter_opts, key="ioc_rep_filter")
            ioc_sort = f5.selectbox(
                "Sort order",
                ["Newest first", "Oldest first", "Most shared cases", "Reputation (high to low)"],
                key="ioc_sort_mode",
            )
            ioc_page_size = f6.selectbox("Rows / page", options=[10, 25, 50], index=0, key="ioc_page_size")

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
            st.info(
                "No IOCs match the current search and filter criteria. Try clearing filters or running a new investigation.",
                title="No matching indicators",
            )
        else:
            ip_rows = [r for r in ioc_rows if r.get("ioc_type") == "ip_addresses"]
            dom_rows = [r for r in ioc_rows if r.get("ioc_type") == "domains"]
            url_rows = [r for r in ioc_rows if r.get("ioc_type") == "urls"]
            hash_rows = [r for r in ioc_rows if r.get("ioc_type") == "sha256_hashes"]

            # Categorized IOC Tables
            tab_all, tab_ip, tab_dom, tab_url, tab_hash = st.tabs(
                [
                    f":material/fingerprint: All ({len(ioc_rows)})",
                    f":material/router: IP addresses ({len(ip_rows)})",
                    f":material/domain: Domains ({len(dom_rows)})",
                    f":material/link: URLs ({len(url_rows)})",
                    f":material/tag: File hashes ({len(hash_rows)})",
                ]
            )
            with tab_all:
                _render_ioc_category_table(ioc_rows, first_seen_map, last_seen_map, "ioc_tbl_all", ioc_page_size, ioc_sort)
            with tab_ip:
                _render_ioc_category_table(ip_rows, first_seen_map, last_seen_map, "ioc_tbl_ip", ioc_page_size, ioc_sort)
            with tab_dom:
                _render_ioc_category_table(dom_rows, first_seen_map, last_seen_map, "ioc_tbl_dom", ioc_page_size, ioc_sort)
            with tab_url:
                _render_ioc_category_table(url_rows, first_seen_map, last_seen_map, "ioc_tbl_url", ioc_page_size, ioc_sort)
            with tab_hash:
                _render_ioc_category_table(hash_rows, first_seen_map, last_seen_map, "ioc_tbl_hash", ioc_page_size, ioc_sort)

            # Safe Export & Defanged Copy Block
            exp_c1, exp_c2 = st.columns([1.2, 2.8], vertical_alignment="center")
            export_df = pd.DataFrame(
                [
                    {
                        "Case ID": r["case_id"],
                        "Email File": r["filename"],
                        "IOC Type": r["ioc_type"],
                        "IOC Value (Defanged)": _defang_ioc(str(r["ioc_type"]), str(r["ioc_value"])),
                        "Source": r["source"],
                        "Reputation": r["reputation"],
                        "Provider": r["provider"],
                        "Detection Info": r["detection_info"],
                        "Related Cases": int(r["related_case_count"] or 0),
                        "First Seen (UTC)": first_seen_map.get((r["ioc_type"], r["ioc_value"]), r.get("investigated_at") or ""),
                        "Last Seen (UTC)": last_seen_map.get((r["ioc_type"], r["ioc_value"]), r.get("investigated_at") or ""),
                    }
                    for r in ioc_rows
                ]
            ).map(sanitize_csv_cell)
            with exp_c1:
                st.download_button(
                    "Download sanitized IOC CSV",
                    data=export_df.to_csv(index=False).encode("utf-8"),
                    file_name="vphishing_iocs.csv",
                    mime="text/csv",
                    icon=":material/download:",
                    width="stretch",
                    on_click=_audit_export,
                    args=(auth_ctx, active_db_key, "ioc_csv_exported", "iocs", f"rows={len(export_df)}"),
                )
            with exp_c2:
                st.caption("All URLs, domains, IPs, and emails are defanged before display and CSV-sanitized against formula injection.")

            seen_defanged: list[str] = []
            seen_keys: set[tuple[str, str]] = set()
            for row in ioc_rows:
                pair = (str(row.get("ioc_type", "")), str(row.get("ioc_value", "")))
                if pair not in seen_keys:
                    seen_keys.add(pair)
                    seen_defanged.append(f"[{pair[0]}] {_defang_ioc(pair[0], pair[1])}")
            with st.expander("Copy-ready defanged IOCs (for tickets & blocklists)", icon=":material/content_copy:"):
                st.code("\n".join(seen_defanged), language="text")

            # IOC Detail View
            unique_pairs = sorted(seen_keys)
            pair_keys = [f"{t}||{v}" for t, v in unique_pairs]
            pair_labels = {
                f"{t}||{v}": f"[{_ioc_type_meta(t)[0]}] {_defang_ioc(t, v)}"
                for t, v in unique_pairs
            }
            if st.session_state.get("ioc_selected_key") not in pair_keys:
                st.session_state["ioc_selected_key"] = pair_keys[0]

            with st.card("IOC detail view", icon=":material/troubleshoot:"):
                sel_ioc_key = st.selectbox(
                    "Select indicator to inspect",
                    options=pair_keys,
                    format_func=lambda k: pair_labels.get(k, k),
                    key="ioc_selected_key",
                )
                sel_type, sel_val = sel_ioc_key.split("||", 1)
                sel_label, sel_icon = _ioc_type_meta(sel_type)
                matching_rows = [
                    r for r in org_all_iocs if r.get("ioc_type") == sel_type and r.get("ioc_value") == sel_val
                ]
                latest_row = max(matching_rows, key=lambda r: str(r.get("investigated_at") or ""))
                ti_status, ti_note = _classify_ti_status(
                    str(latest_row.get("reputation") or ""),
                    str(latest_row.get("provider") or ""),
                    str(latest_row.get("detection_info") or ""),
                )
                defanged_sel = _defang_ioc(sel_type, sel_val)

                det_l, det_r = st.columns([1.3, 1.0], vertical_alignment="top")
                with det_l:
                    with st.container(border=True):
                        st.markdown(f"**{sel_icon} Indicator information** &nbsp; :blue-badge[{sel_label}]")
                        st.caption("Defanged / safe copy-ready value (use the copy icon on the code block):")
                        st.code(defanged_sel, language="text")
                        if sel_type == "urls":
                            st.caption("URLs are never opened automatically and remain defanged to prevent accidental clicks.")
                        im1, im2, im3 = st.columns(3)
                        im1.metric("Associated cases", len({r["case_id"] for r in matching_rows}), border=True)
                        im2.metric("First seen (UTC)", first_seen_map.get((sel_type, sel_val), "N/A")[:10], border=True)
                        im3.metric("Last seen (UTC)", last_seen_map.get((sel_type, sel_val), "N/A")[:10], border=True)

                        st.markdown("**Associated email investigations**")
                        assoc_df = pd.DataFrame(
                            [
                                {
                                    "Case ID": r["case_id"],
                                    "Email File": r["filename"],
                                    "Verdict": r.get("verdict") or "Pending analyst review",
                                    "Investigated (UTC)": r.get("investigated_at") or "",
                                }
                                for r in matching_rows
                            ]
                        )
                        assoc_df["Investigated (UTC)"] = pd.to_datetime(
                            assoc_df["Investigated (UTC)"], utc=True, errors="coerce"
                        )
                        st.dataframe(
                            assoc_df,
                            column_config={
                                "Investigated (UTC)": st.column_config.DatetimeColumn(
                                    "Investigated (UTC)", format="YYYY-MM-DD HH:mm"
                                ),
                            },
                            hide_index=True,
                            alt="Associated cases containing the selected indicator",
                        )
                        first_case_id = str(latest_row.get("case_id") or "")
                        if first_case_id:
                            st.button(
                                f"Inspect {first_case_id} in Dashboard",
                                key="ioc_jump_case_btn",
                                icon=":material/open_in_new:",
                                on_click=_navigate_to_case,
                                args=(first_case_id,),
                            )

                with det_r:
                    with st.container(border=True):
                        st.markdown("**:material/radar: Threat intelligence**")
                        ti_badge_map = {
                            "Malicious detection": f":red-badge[:material/dangerous: {ti_status}]",
                            "Suspicious signal": f":orange-badge[:material/warning: {ti_status}]",
                            "No detection": f":green-badge[:material/check_circle: {ti_status}]",
                            "Lookup failed": f":orange-badge[:material/error: {ti_status}]",
                            "Blocked by policy": f":blue-badge[:material/shield: {ti_status}]",
                            "Not found": f":gray-badge[:material/search_off: {ti_status}]",
                            "Not checked": f":gray-badge[:material/schedule: {ti_status}]",
                        }
                        st.markdown(ti_badge_map.get(ti_status, f":gray-badge[{ti_status}]"))
                        st.caption(ti_note)
                        st.table(
                            {
                                ":material/source: Source": str(latest_row.get("source") or "N/A"),
                                ":material/cloud: Provider": str(latest_row.get("provider") or "offline"),
                                ":material/shield: Stored reputation": str(latest_row.get("reputation") or "unknown"),
                                ":material/info: Detection summary": str(latest_row.get("detection_info") or "None recorded"),
                                ":material/schedule: Lookup timestamp": str(latest_row.get("investigated_at") or "N/A"),
                            },
                            border="horizontal",
                        )
                        if not org_intel_permitted:
                            st.info(
                                "External threat intelligence is disabled for this organization (`allow_external_intel=False`). "
                                "Indicators are not sent to VirusTotal or URLScan.io.",
                                title="Offline organization policy",
                            )
                        else:
                            st.caption(
                                "Missing or clean intelligence is not proof an indicator is safe. "
                                "External lookups run only during approved investigations on the Email Investigation page."
                            )

                with st.expander("Technical details (raw stored records)", icon=":material/code:"):
                    st.json(matching_rows)

        # Cross-Case IOC Correlation View
        with st.card("Cross-case IOC correlations", icon=":material/hub:"):
            if correlations:
                c_dom = sum(1 for x in correlations if x["ioc_type"] == "domains")
                c_ip = sum(1 for x in correlations if x["ioc_type"] == "ip_addresses")
                c_url = sum(1 for x in correlations if x["ioc_type"] == "urls")
                c_hash = sum(1 for x in correlations if x["ioc_type"] == "sha256_hashes")
                cc1, cc2, cc3, cc4 = st.columns(4)
                cc1.metric("Shared domains", c_dom, border=True)
                cc2.metric("Shared IPs", c_ip, border=True)
                cc3.metric("Shared URLs", c_url, border=True)
                cc4.metric("Repeated hashes", c_hash, border=True)

                chart_corr_df = pd.DataFrame(
                    [
                        {
                            "Indicator": f"{_ioc_type_meta(x['ioc_type'])[0]}: {_defang_ioc(x['ioc_type'], x['ioc_value'])[:42]}",
                            "Cases": int(x["case_count"]),
                            "Reputation": str(x.get("reputation") or "unknown").lower(),
                        }
                        for x in correlations[:10]
                    ]
                )
                corr_palette = [
                    {"malicious": "#EF4444", "suspicious": "#F59E0B", "clean": "#22C55E"}.get(r, "#38BDF8")
                    for r in chart_corr_df["Reputation"]
                ]
                st.echarts_chart(
                    {
                        "color": corr_palette,
                        "tooltip": {"trigger": "axis"},
                        "grid": {"left": "4%", "right": "6%", "top": 12, "bottom": 18, "containLabel": True},
                        "dataset": {"source": chart_corr_df[["Indicator", "Cases"]]},
                        "xAxis": {"type": "value", "minInterval": 1},
                        "yAxis": {"type": "category", "inverse": True},
                        "series": [{"type": "bar", "barMaxWidth": 24, "itemStyle": {"borderRadius": [0, 6, 6, 0]}}],
                    },
                    height=max(180, len(chart_corr_df) * 34),
                    alt="Horizontal bar chart showing IOCs shared across two or more organization cases",
                )

                corr_df = pd.DataFrame(
                    [
                        {
                            "Type": _ioc_type_meta(x["ioc_type"])[0],
                            "Defanged Indicator": _defang_ioc(x["ioc_type"], x["ioc_value"]),
                            "Shared Cases": int(x["case_count"]),
                            "Related Case IDs": ", ".join(x.get("related_case_ids") or []),
                            "Related Emails": ", ".join(x.get("related_filenames") or []),
                            "Reputation": [str(x.get("reputation") or "unknown").lower()],
                            "Analyst Guidance": x.get("correlation_note") or "",
                        }
                        for x in correlations
                    ]
                )
                st.dataframe(
                    corr_df,
                    column_config={
                        "Shared Cases": st.column_config.NumberColumn("Shared Cases", format="%d"),
                        "Reputation": st.column_config.MultiselectColumn(
                            "Reputation",
                            options=["malicious", "suspicious", "clean", "unknown"],
                            color=["#EF4444", "#F59E0B", "#22C55E", "#64748B"],
                        ),
                    },
                    hide_index=True,
                    alt="Indicators shared across two or more distinct organization cases",
                )
                st.caption(
                    "Shared indicators across emails are supporting correlation evidence only — not definitive proof of a single actor or campaign."
                )
            else:
                st.info(
                    "No repeated IOCs observed across multiple cases in this organization yet.",
                    title="No cross-case correlations",
                )


# -----------------------------
# REPORTS PAGE
# -----------------------------
elif page == "Reports":
    st.header("Investigation reports", icon=":material/description:", anchor=False)
    st.caption("Generate, preview, and export tenant-scoped phishing investigation reports in SOC-ready formats.")

    if not has_permission(auth_ctx.role, "export_reports"):
        st.error(
            "Your role does not permit viewing or exporting investigation reports.",
            title="Access denied",
        )
        st.stop()

    report_generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    all_cases = cached_list_cases(active_db_key, active_org_id, active_role_key, auth_ctx)

    st.markdown(
        f":blue-badge[:material/corporate_fare: {auth_ctx.organization_name}] &nbsp; "
        f":gray-badge[:material/folder: {len(all_cases)} cases available] &nbsp; "
        f":gray-badge[:material/schedule: Prepared {report_generated_at}]"
    )

    if not all_cases:
        st.info(
            "No investigation reports saved yet for this organization. Complete an email investigation first to generate exports.",
            title="No reports available",
        )
    else:
        # Searchable Case Selector
        with st.card("Select investigation case", icon=":material/manage_search:"):
            report_search = st.text_input(
                "Filter cases",
                key="report_case_search",
                placeholder="Search by Case ID, filename, sender, or verdict...",
            )
            matching_cases = all_cases
            if report_search.strip():
                rq = report_search.strip().lower()
                matching_cases = [
                    c
                    for c in all_cases
                    if rq in str(c.get("case_id") or "").lower()
                    or rq in str(c.get("filename") or "").lower()
                    or rq in str(c.get("sender") or "").lower()
                    or rq in str(c.get("verdict") or "").lower()
                ]

            if not matching_cases:
                st.info(
                    "No cases match your search query. Clear the search box to see all organization cases.",
                    title="No matching cases",
                )
                selected_id = None
            else:
                case_options = [c["case_id"] for c in matching_cases]
                case_label_map = {
                    c["case_id"]: (
                        f"{c['case_id']} — {c['filename']} | "
                        f"{c.get('sender') or 'N/A'} | "
                        f"{c['verdict']} | {c['risk_score']}/100 | "
                        f"{str(c.get('created_at') or '')[:10]}"
                    )
                    for c in matching_cases
                }
                if st.session_state.get("report_case_select") not in case_options:
                    st.session_state["report_case_select"] = case_options[0]
                selected_id = st.selectbox(
                    "Select case to export",
                    options=case_options,
                    format_func=lambda cid: case_label_map.get(cid, cid),
                    key="report_case_select",
                )

        if selected_id:
            try:
                case_record = cached_get_case(
                    selected_id, active_db_key, active_org_id, active_role_key, auth_ctx
                )
            except AuthorizationError as auth_err:
                st.error(str(auth_err), title="Access denied")
                case_record = None
            except Exception:
                logger.exception("Failed loading case for report case_id=%s", selected_id)
                st.error("Unable to load the selected case record.", title="Case load failed")
                case_record = None

            if not case_record:
                st.warning(
                    "The selected case record could not be found or is no longer accessible.",
                    title="Case unavailable",
                )
            else:
                try:
                    with st.spinner("Preparing report exports..."):
                        structured = build_structured_report(
                            case_record,
                            db_path=active_db_path,
                            organization_id=active_org_id,
                            auth_context=auth_ctx,
                        )
                        soc_json_str = json.dumps(structured, indent=4)
                        raw_json_str = json.dumps(case_record.get("report") or {}, indent=4)
                        html_report_str = _build_printable_html_report(case_record, structured)
                        md_report_str = _build_markdown_report(case_record, structured)
                except AuthorizationError as auth_err:
                    st.error(str(auth_err), title="Access denied")
                    st.stop()
                except Exception:
                    logger.exception("Failed generating report exports case_id=%s", selected_id)
                    st.error(
                        "Report generation failed for the selected case. Check logs for details.",
                        title="Export preparation failed",
                    )
                    st.stop()

                report_data = case_record.get("report") or {}
                headers = report_data.get("header_analysis") or {}
                auth_res = headers.get("authentication") or {}
                iocs = report_data.get("ioc_results") or {}
                url_items = report_data.get("url_analysis") or []
                att_items = (report_data.get("attachment_analysis") or {}).get("attachments") or []
                domain_intel = report_data.get("domain_intel") or {}
                case_status = _case_status_label(str(case_record.get("verdict") or "Pending analyst review"))
                case_subject = str(headers.get("subject") or "Not stored by header analyzer")
                score_val = int(structured.get("risk_score", 0) or 0)
                prio_val = str(structured.get("priority", "LOW") or "LOW")
                verdict_val = str(structured.get("analyst_verdict", "Pending analyst review") or "Pending analyst review")

                # Selected Case Overview
                with st.card("Selected case overview", icon=":material/fact_check:"):
                    st.markdown(
                        f"**Automated risk:** {_priority_badge_md(prio_val)} &nbsp; "
                        f"**Analyst verdict:** {_verdict_badge_md(verdict_val)} &nbsp; "
                        f":blue-badge[:material/flag: Status: {case_status}]"
                    )
                    st.progress(min(max(score_val, 0), 100) / 100)
                    om1, om2, om3, om4 = st.columns(4)
                    om1.metric("Risk score", f"{score_val}/100", border=True, help="Automated heuristic score (not a confirmed verdict).")
                    om2.metric("Risk priority", prio_val, border=True)
                    om3.metric("Analyst verdict", verdict_val, border=True)
                    om4.metric("Status", case_status, border=True, help="Derived from verdict: Open while pending analyst review.")
                    st.caption(
                        "Automated risk scores provide triage prioritization only and are kept strictly separate from the final analyst-assigned verdict."
                    )
                    st.table(
                        {
                            ":material/folder: Case ID": str(case_record["case_id"]),
                            ":material/description: Email file": str(case_record.get("filename") or "N/A"),
                            ":material/subject: Email subject": case_subject,
                            ":material/mail: Sender": str(structured.get("email_sender") or "N/A"),
                            ":material/calendar_today: Case created (UTC)": str(case_record.get("created_at") or "N/A"),
                            ":material/person: Analyst": str(case_record.get("analyst") or "N/A"),
                            ":material/fingerprint: Email SHA-256": f"{str(case_record.get('email_sha256') or '')[:24]}...",
                            ":material/radar: External intel": "Enabled" if case_record.get("external_intel_enabled") else "Offline static mode",
                        },
                        border="horizontal",
                    )

                # Export Options (4 Consistent Cards — Preserves All 4 Formats & Audit Hooks)
                with st.card("Export investigation report", icon=":material/download:"):
                    st.caption(
                        "All files are prepared in memory from the authorized organization's case record. "
                        "Download events are recorded in the organization audit log."
                    )
                    ex_row1 = st.columns(2)
                    with ex_row1[0]:
                        with st.container(border=True):
                            st.markdown("**:material/data_object: Structured SOC report** &nbsp; :blue-badge[JSON]")
                            st.caption("Normalized schema with case metadata, findings, defanged URLs, hashes, IOC correlation, and analyst verdict.")
                            st.caption(f"File: `{case_record['case_id']}_soc_report.json` · Size: `{_format_file_size(len(soc_json_str.encode('utf-8')))}`")
                            st.download_button(
                                "Download structured SOC report (JSON)",
                                data=soc_json_str,
                                file_name=f"{case_record['case_id']}_soc_report.json",
                                mime="application/json",
                                icon=":material/download:",
                                width="stretch",
                                key="rep_dl_soc_json",
                                on_click=_audit_export,
                                args=(auth_ctx, active_db_key, "report_exported", "case", case_record["case_id"]),
                            )
                    with ex_row1[1]:
                        with st.container(border=True):
                            st.markdown("**:material/code: Raw triage payload** &nbsp; :gray-badge[JSON]")
                            st.caption("Complete persisted analyzer output from the triage pipeline for SIEM ingestion or deep archival.")
                            st.caption(f"File: `{case_record['case_id']}_raw_report.json` · Size: `{_format_file_size(len(raw_json_str.encode('utf-8')))}`")
                            st.download_button(
                                "Download raw triage payload (JSON)",
                                data=raw_json_str,
                                file_name=f"{case_record['case_id']}_raw_report.json",
                                mime="application/json",
                                icon=":material/download:",
                                width="stretch",
                                key="rep_dl_raw_json",
                                on_click=_audit_export,
                                args=(auth_ctx, active_db_key, "raw_report_exported", "case", case_record["case_id"]),
                            )

                    ex_row2 = st.columns(2)
                    with ex_row2[0]:
                        with st.container(border=True):
                            st.markdown("**:material/print: Printable investigation report** &nbsp; :green-badge[HTML]")
                            st.caption("Self-contained, HTML-escaped report formatted for browser viewing, PDF printing, or portfolio showcase.")
                            st.caption(f"File: `{case_record['case_id']}_report.html` · Size: `{_format_file_size(len(html_report_str.encode('utf-8')))}`")
                            st.download_button(
                                "Download printable report (HTML)",
                                data=html_report_str,
                                file_name=f"{case_record['case_id']}_report.html",
                                mime="text/html",
                                icon=":material/print:",
                                width="stretch",
                                key="rep_dl_html",
                                on_click=_audit_export,
                                args=(auth_ctx, active_db_key, "html_report_exported", "case", case_record["case_id"]),
                            )
                    with ex_row2[1]:
                        with st.container(border=True):
                            st.markdown("**:material/description: Incident report** &nbsp; :orange-badge[Markdown]")
                            st.caption("Clean Markdown summary ready for Jira/ServiceNow tickets, wikis, GitHub documentation, or SOC handoffs.")
                            st.caption(f"File: `{case_record['case_id']}_report.md` · Size: `{_format_file_size(len(md_report_str.encode('utf-8')))}`")
                            st.download_button(
                                "Download incident report (Markdown)",
                                data=md_report_str,
                                file_name=f"{case_record['case_id']}_report.md",
                                mime="text/markdown",
                                icon=":material/description:",
                                width="stretch",
                                key="rep_dl_md",
                                on_click=_audit_export,
                                args=(auth_ctx, active_db_key, "markdown_report_exported", "case", case_record["case_id"]),
                            )

                # Organized Report Preview
                with st.card("Report preview", icon=":material/preview:"):
                    pt_ov, pt_hdr, pt_ev, pt_ti, pt_risk = st.tabs(
                        [
                            ":material/folder: Overview & email",
                            ":material/dns: Headers & sender",
                            ":material/link: URLs & attachments",
                            ":material/fingerprint: Threat intel & IOCs",
                            ":material/gavel: Risk, verdict & metadata",
                        ]
                    )

                    with pt_ov:
                        st.markdown("**Case overview**")
                        st.markdown(
                            f"- **Case ID:** `{case_record['case_id']}`\n"
                            f"- **Organization:** `{auth_ctx.organization_name}` (`{active_org_id}`)\n"
                            f"- **Status:** {case_status}\n"
                            f"- **Analyst:** `{case_record.get('analyst') or 'N/A'}`"
                        )
                        st.markdown("**Email information**")
                        st.table(
                            {
                                ":material/description: File name": str(case_record.get("filename") or "N/A"),
                                ":material/fingerprint: Email SHA-256": str(case_record.get("email_sha256") or "N/A"),
                                ":material/mail: Sender (From)": str(structured.get("email_sender") or "N/A"),
                                ":material/subject: Subject": case_subject,
                                ":material/route: Return-Path": str(headers.get("return_path") or "N/A"),
                                ":material/tag: Message-ID": str(headers.get("message_id") or "N/A"),
                            },
                            border="horizontal",
                        )

                    with pt_hdr:
                        st.markdown("**Header analysis**")
                        st.markdown(
                            f"{_auth_badge_md('SPF', auth_res.get('spf'))} &nbsp; "
                            f"{_auth_badge_md('DKIM', auth_res.get('dkim'))} &nbsp; "
                            f"{_auth_badge_md('DMARC', auth_res.get('dmarc'))}"
                        )
                        st.markdown("**Sender analysis**")
                        f_dom = str(headers.get("from_domain") or "").strip()
                        r_dom = str(headers.get("return_path_domain") or "").strip()
                        align_label = (
                            "Aligned"
                            if (f_dom and r_dom and f_dom.lower() == r_dom.lower())
                            else ("Mismatch" if (f_dom and r_dom) else "Incomplete")
                        )
                        s1, s2, s3 = st.columns(3)
                        s1.metric("From domain", f_dom or "N/A", border=True)
                        s2.metric("Return-Path domain", r_dom or "N/A", border=True)
                        s3.metric("Alignment", align_label, border=True)
                        obs_list = headers.get("observations") or []
                        if obs_list:
                            st.markdown("**Observations**")
                            for obs in obs_list:
                                st.caption(f"• {obs}")
                        hops = headers.get("received_headers") or []
                        if hops:
                            with st.expander(f"Received routing hops ({len(hops)})", icon=":material/route:"):
                                st.code(
                                    "\n\n".join(f"--- Hop {i + 1} ---\n{h}" for i, h in enumerate(hops)),
                                    language="text",
                                )

                    with pt_ev:
                        st.markdown(f"**URL findings ({len(url_items)})**")
                        if url_items:
                            st.dataframe(
                                pd.DataFrame(
                                    [
                                        {
                                            "Defanged URL": u.get("static_analysis", {}).get("defanged_url", ""),
                                            "Domain": u.get("static_analysis", {}).get("registered_domain", ""),
                                            "Findings": ", ".join(u.get("static_analysis", {}).get("findings", [])) or "None",
                                            "VirusTotal": _format_vt_summary(u.get("virustotal")),
                                            "URLScan": _format_urlscan_summary(u.get("urlscan")),
                                        }
                                        for u in url_items
                                    ]
                                ),
                                hide_index=True,
                                alt="Defanged URL findings included in this investigation report",
                            )
                        else:
                            st.caption("No URLs extracted in this case.")

                        st.markdown(f"**Attachment findings ({len(att_items)})**")
                        if att_items:
                            st.dataframe(
                                pd.DataFrame(
                                    [
                                        {
                                            "Filename": a.get("filename", ""),
                                            "Type": a.get("actual_file_type", ""),
                                            "Size": _format_file_size(a.get("size_bytes", 0)),
                                            "SHA-256": a.get("sha256", ""),
                                            "Findings": ", ".join(a.get("findings", [])) or "None",
                                            "VirusTotal": _format_vt_summary(a.get("virustotal")),
                                        }
                                        for a in att_items
                                    ]
                                ),
                                hide_index=True,
                                alt="Attachment findings included in this investigation report",
                            )
                        else:
                            st.caption("No file attachments present in this case.")

                    with pt_ti:
                        st.markdown("**Threat intelligence**")
                        ti_enr = (structured.get("threat_intelligence") or {}).get("ioc_enrichment") or []
                        st.caption(
                            f"External intelligence enabled: `{'Yes' if case_record.get('external_intel_enabled') else 'No (offline static)'}` · "
                            f"Sender domain lookup status: `{domain_intel.get('status') or 'not_requested'}` · "
                            f"Enriched IOC entries: **{len(ti_enr)}**"
                        )
                        st.markdown("**IOC summary**")
                        im1, im2, im3, im4, im5 = st.columns(5)
                        im1.metric("IPs", len(iocs.get("ip_addresses", [])), border=True)
                        im2.metric("Domains", len(iocs.get("domains", [])), border=True)
                        im3.metric("URLs", len(iocs.get("urls", [])), border=True)
                        im4.metric("Emails", len(iocs.get("email_addresses", [])), border=True)
                        im5.metric("SHA-256", len(iocs.get("sha256_hashes", [])), border=True)

                        corr_list = structured.get("correlated_iocs") or []
                        if corr_list:
                            st.markdown(f"**Cross-case correlated IOCs ({len(corr_list)})**")
                            st.dataframe(
                                pd.DataFrame(
                                    [
                                        {
                                            "Type": _ioc_type_meta(str(c.get("ioc_type") or ""))[0],
                                            "Defanged Indicator": _defang_ioc(str(c.get("ioc_type") or ""), str(c.get("ioc_value") or "")),
                                            "Shared Cases": int(c.get("case_count") or 0),
                                            "Related Cases": ", ".join(c.get("related_case_ids") or []),
                                        }
                                        for c in corr_list
                                    ]
                                ),
                                hide_index=True,
                                alt="Correlated IOCs included in this investigation report",
                            )
                        defanged_rep_lines: list[str] = []
                        for i_type in ("ip_addresses", "domains", "urls", "email_addresses", "sha256_hashes"):
                            for val in iocs.get(i_type, []):
                                defanged_rep_lines.append(f"[{i_type}] {_defang_ioc(i_type, val)}")
                        if defanged_rep_lines:
                            with st.expander("Copy-ready defanged IOCs", icon=":material/content_copy:"):
                                st.code("\n".join(defanged_rep_lines), language="text")

                    with pt_risk:
                        st.markdown("**Risk assessment (automated)**")
                        st.write(f"Score: **{score_val}/100 ({prio_val})**")
                        reasons_list = structured.get("reasons") or []
                        if reasons_list:
                            for r in reasons_list:
                                st.warning(r, icon=":material/warning:")
                        else:
                            st.success("No configured risk indicators triggered.", icon=":material/check_circle:")

                        st.markdown("**Analyst verdict**")
                        st.markdown(f"{_verdict_badge_md(verdict_val)}")
                        notes_val = (structured.get("analyst_notes") or "").strip()
                        st.caption(f"Analyst notes: {notes_val if notes_val else 'No analyst notes recorded.'}")

                        st.markdown("**Investigation metadata**")
                        st.table(
                            {
                                ":material/schedule: Report prepared (UTC)": report_generated_at,
                                ":material/calendar_today: Case created (UTC)": str(case_record.get("created_at") or "N/A"),
                                ":material/folder: Case ID": str(case_record["case_id"]),
                                ":material/corporate_fare: Organization": f"{auth_ctx.organization_name} ({active_org_id})",
                                ":material/description: Available formats": "Structured JSON, Raw JSON, Printable HTML, Markdown",
                            },
                            border="horizontal",
                        )

                    with st.expander("Preview raw structured SOC report (JSON)", icon=":material/data_object:"):
                        st.json(structured)


# -----------------------------
# ORGANIZATION ADMINISTRATION PAGE
# -----------------------------
elif page == "Organization Admin":
    st.header("Organization administration", icon=":material/admin_panel_settings:", anchor=False)
    st.caption("Manage organization settings, member roles, external intelligence policies, and tenant access.")

    can_manage_org = (
        has_permission(auth_ctx.role, "manage_members")
        or has_permission(auth_ctx.role, "manage_org_settings")
    )
    if not (can_manage_org or auth_ctx.is_platform_admin):
        st.error("Administrator privileges are required.", title="Access denied")
        st.stop()

    org_record = get_organization(active_org_id, db_path=active_db_path)
    org_cases = cached_list_cases(active_db_key, active_org_id, active_role_key, auth_ctx)
    org_iocs = cached_list_iocs(active_db_key, active_org_id, active_role_key, auth_ctx)
    org_pending_cnt = sum(1 for c in org_cases if c["verdict"] == "Pending analyst review")
    org_unique_ioc_cnt = len({(r["ioc_type"], r["ioc_value"]) for r in org_iocs})
    members: list[dict[str, Any]] = []
    if has_permission(auth_ctx.role, "manage_members"):
        try:
            members = list_organization_members(auth_ctx, db_path=active_db_path)
        except AuthorizationError as err:
            st.error(str(err), title="Access denied")
            members = []
    active_members_cnt = sum(1 for m in members if bool(m.get("is_active", 0)))

    org_name_disp = str((org_record or {}).get("name") or auth_ctx.organization_name)
    org_slug_disp = str((org_record or {}).get("slug") or auth_ctx.organization_slug)
    org_active_bool = bool((org_record or {}).get("is_active", 1))
    org_intel_bool = bool((org_record or {}).get("allow_external_intel", 0))
    status_badge = (
        ":green-badge[:material/check_circle: Active]"
        if org_active_bool
        else ":red-badge[:material/block: Inactive]"
    )
    intel_hdr_badge = (
        ":green-badge[:material/verified_user: External intel allowed]"
        if org_intel_bool
        else ":gray-badge[:material/shield: Offline policy]"
    )
    st.markdown(
        f":blue-badge[:material/corporate_fare: {org_name_disp} ({org_slug_disp})] &nbsp; "
        f"{status_badge} &nbsp; {intel_hdr_badge} &nbsp; "
        f"{_role_badge_md(auth_ctx.role, auth_ctx.is_platform_admin)}"
    )

    # Organization Statistics (real tenant-scoped counts)
    ks1, ks2, ks3, ks4 = st.columns(4)
    ks1.metric("Active members", active_members_cnt, border=True, help="Active memberships assigned to this organization.")
    ks2.metric("Cases investigated", len(org_cases), border=True, help="Total cases stored for this organization.")
    ks3.metric("Pending review", org_pending_cnt, border=True, help="Cases awaiting final analyst verdict.")
    ks4.metric("Unique IOCs", org_unique_ioc_cnt, border=True, help="Distinct indicators tracked across organization cases.")

    # Pending users query (platform_admin only — prevents cross-tenant user enumeration)
    pending_users: list[dict[str, Any]] = []
    if auth_ctx.is_platform_admin:
        try:
            pending_users = list_unassigned_users_as_platform_admin(auth_ctx, db_path=active_db_path)
        except AuthorizationError as err:
            st.error(str(err), title="Access denied")
            pending_users = []

    orgs_overview: list[dict[str, Any]] = []
    if auth_ctx.is_platform_admin:
        orgs_overview = get_platform_organizations_overview(auth_ctx, db_path=active_db_path)

    # Dynamic workspace tabs based on authorized permissions
    tab_labels = [":material/corporate_fare: Overview & policy"]
    if has_permission(auth_ctx.role, "manage_members"):
        tab_labels.append(f":material/group: Members & roles ({len(members)})")
    if auth_ctx.is_platform_admin:
        tab_labels.append(f":material/person_add: Access queue ({len(pending_users)})")
        tab_labels.append(f":material/domain: Platform tenants ({len(orgs_overview)})")

    admin_tabs = st.tabs(tab_labels)
    tab_idx = 0

    # Tab 1: Overview & External Threat Intelligence Policy
    with admin_tabs[tab_idx]:
        tab_idx += 1
        if org_record:
            with st.card("Organization details", icon=":material/corporate_fare:"):
                od1, od2, od3, od4 = st.columns(4)
                od1.metric("Organization name", org_name_disp, border=True)
                od2.metric("Slug", org_slug_disp, border=True)
                od3.metric("Status", "Active" if org_active_bool else "Inactive", border=True)
                od4.metric("External intel policy", "Allowed" if org_intel_bool else "Disabled", border=True)
                if has_permission(auth_ctx.role, "manage_org_settings"):
                    with st.expander("Edit organization name & slug", icon=":material/edit:", expanded=False):
                        with st.form("org_identity_form", border=False):
                            ed1, ed2 = st.columns(2)
                            edit_org_name = ed1.text_input(
                                "Organization name",
                                value=org_name_disp,
                                max_chars=80,
                                key="org_edit_name",
                            )
                            edit_org_slug = ed2.text_input(
                                "Organization slug",
                                value=org_slug_disp,
                                max_chars=64,
                                key="org_edit_slug",
                            )
                            rename_saved = st.form_submit_button(
                                "Save organization details",
                                icon=":material/save:",
                            )
                        if rename_saved:
                            try:
                                update_organization_settings(
                                    auth_ctx,
                                    name=edit_org_name,
                                    slug=edit_org_slug,
                                    db_path=active_db_path,
                                )
                                st.cache_data.clear()
                                st.success("Updated organization name and slug.")
                                st.rerun()
                            except (AuthorizationError, ValueError) as err:
                                st.error(str(err), title="Update failed")
                with st.expander("Administrative identifiers", icon=":material/badge:"):
                    st.table(
                        {
                            ":material/tag: Organization ID": str(org_record["id"]),
                            ":material/verified_user: Auth0 Org ID": str(org_record.get("auth0_org_id") or "Not bound"),
                        },
                        border="horizontal",
                    )

            if has_permission(auth_ctx.role, "manage_org_settings"):
                with st.card("External threat intelligence policy", icon=":material/policy:"):
                    st.markdown(
                        f"**Current policy:** {intel_hdr_badge}"
                    )
                    with st.form("org_intel_policy_form", border=False):
                        intel_toggle = st.toggle(
                            "Allow analysts in this organization to run VirusTotal / URLScan.io lookups",
                            value=org_intel_bool,
                            key="org_allow_external_intel_toggle",
                        )
                        st.caption(
                            "When disabled, backend integrations block all outbound VirusTotal and URLScan.io requests "
                            "for this organization. Zero URLs, domains, or attachment hashes leave the platform. "
                            "API keys remain server-side environment secrets and are never exposed."
                        )
                        policy_saved = st.form_submit_button("Save policy", type="primary", icon=":material/save:")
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
                            st.error(str(err), title="Policy update failed")

        if has_permission(auth_ctx.role, "manage_members"):
            with st.card("Analyst workload summary", icon=":material/analytics:"):
                activity_rows = get_org_analyst_activity(auth_ctx, db_path=active_db_path)
                if activity_rows:
                    act_df = pd.DataFrame(
                        [
                            {
                                "Member": r["display_name"],
                                "Role": r["role"],
                                "Status": "Active" if r["is_active"] else "Disabled",
                                "Cases Investigated": int(r["cases_investigated"]),
                                "Verdicts Reviewed": int(r["verdicts_reviewed"]),
                            }
                            for r in activity_rows
                        ]
                    )
                    st.echarts_chart(
                        {
                            "legend": {"top": 0},
                            "tooltip": {"trigger": "axis"},
                            "grid": {"left": "4%", "right": "4%", "top": 34, "bottom": 24, "containLabel": True},
                            "dataset": {
                                "source": act_df[["Member", "Cases Investigated", "Verdicts Reviewed"]]
                            },
                            "xAxis": {"type": "category"},
                            "yAxis": {"type": "value", "minInterval": 1},
                            "series": [
                                {"type": "bar", "name": "Cases Investigated", "barMaxWidth": 30},
                                {"type": "bar", "name": "Verdicts Reviewed", "barMaxWidth": 30},
                            ],
                        },
                        height=220,
                        alt="Grouped bar chart comparing cases investigated and verdicts reviewed per analyst",
                    )
                    st.dataframe(
                        act_df,
                        column_config={
                            "Cases Investigated": st.column_config.NumberColumn("Cases Investigated", format="%d"),
                            "Verdicts Reviewed": st.column_config.NumberColumn("Verdicts Reviewed", format="%d"),
                        },
                        hide_index=True,
                        alt="Aggregate cases investigated and verdicts reviewed per member",
                    )
                else:
                    st.caption("No member activity recorded yet.")

    # Tab 2: Members & Roles
    if has_permission(auth_ctx.role, "manage_members"):
        with admin_tabs[tab_idx]:
            tab_idx += 1
            # Organization Email Invitations (auto-accepted when verified Auth0 user signs in)
            with st.card("Email invitations", icon=":material/mail:"):
                st.caption(
                    "Pre-authorize a verified Auth0 email address before their first sign-in. "
                    "When that user completes Auth0 sign-in with a verified email, their membership activates automatically."
                )
                with st.form("create_org_invite_form", border=False):
                    iv1, iv2, iv3 = st.columns([2.2, 1.2, 1], vertical_alignment="bottom")
                    inv_email = iv1.text_input("Invite email", key="org_invite_email", placeholder="analyst@company.com")
                    inv_role = iv2.selectbox("Role", options=list(VALID_ORG_ROLES), index=1, key="org_invite_role")
                    inv_submit = iv3.form_submit_button("Create invite", type="primary", icon=":material/send:", width="stretch")
                if inv_submit:
                    try:
                        create_organization_invitation(auth_ctx, email=inv_email, role=inv_role, db_path=active_db_path)
                        st.cache_data.clear()
                        st.success(f"Created pending invitation for {inv_email.strip().lower()} ({inv_role}).")
                        st.rerun()
                    except (AuthorizationError, ValueError) as err:
                        st.error(str(err), title="Invitation failed")

                invites = list_organization_invitations(auth_ctx, db_path=active_db_path)
                if invites:
                    inv_df = pd.DataFrame(
                        [
                            {
                                "Email": i["email"],
                                "Role": i["role"],
                                "Status": [i["status"]],
                                "Updated (UTC)": i["updated_at"],
                            }
                            for i in invites
                        ]
                    )
                    inv_df["Updated (UTC)"] = pd.to_datetime(inv_df["Updated (UTC)"], utc=True, errors="coerce")
                    st.dataframe(
                        inv_df,
                        column_config={
                            "Status": st.column_config.MultiselectColumn(
                                "Status",
                                options=["pending", "accepted", "rejected", "revoked"],
                                color=["#F59E0B", "#22C55E", "#EF4444", "#64748B"],
                            ),
                            "Updated (UTC)": st.column_config.DatetimeColumn("Updated (UTC)", format="YYYY-MM-DD HH:mm"),
                        },
                        hide_index=True,
                        alt="Organization email invitations and statuses",
                    )
                    pending_invites = [i for i in invites if i.get("status") == "pending"]
                    if pending_invites:
                        rv1, rv2 = st.columns([3, 1.2], vertical_alignment="bottom")
                        rv_id = rv1.selectbox(
                            "Revoke pending invitation",
                            options=[i["id"] for i in pending_invites],
                            format_func=lambda iid: next(
                                (f"{x['email']} ({x['role']})" for x in pending_invites if x["id"] == iid), iid
                            ),
                            key="revoke_invite_select",
                        )
                        if rv2.button("Revoke", key="revoke_invite_btn", icon=":material/cancel:", width="stretch"):
                            try:
                                revoke_organization_invitation(auth_ctx, rv_id, db_path=active_db_path)
                                st.cache_data.clear()
                                st.success("Invitation revoked.")
                                st.rerun()
                            except (AuthorizationError, ValueError) as err:
                                st.error(str(err), title="Revoke failed")
                else:
                    st.caption("No invitations created for this organization yet.")

            with st.card("Organization members & roles", icon=":material/group:"):
                if members:
                    mf1, mf2, mf3 = st.columns([2, 1.1, 1.1])
                    mem_search = mf1.text_input(
                        "Search members",
                        key="org_mem_search",
                        placeholder="Search by name or email...",
                    )
                    mem_role_flt = mf2.selectbox(
                        "Filter role",
                        options=["All roles"] + list(VALID_ORG_ROLES),
                        key="org_mem_role_filter",
                    )
                    mem_status_flt = mf3.selectbox(
                        "Filter status",
                        options=["All statuses", "Active", "Disabled"],
                        key="org_mem_status_filter",
                    )

                    filtered_members = list(members)
                    if mem_search.strip():
                        mq = mem_search.strip().lower()
                        filtered_members = [
                            m
                            for m in filtered_members
                            if mq in str(m.get("display_name") or "").lower()
                            or mq in str(m.get("email") or "").lower()
                        ]
                    if mem_role_flt != "All roles":
                        filtered_members = [m for m in filtered_members if m.get("role") == mem_role_flt]
                    if mem_status_flt == "Active":
                        filtered_members = [m for m in filtered_members if bool(m.get("is_active", 0))]
                    elif mem_status_flt == "Disabled":
                        filtered_members = [m for m in filtered_members if not bool(m.get("is_active", 0))]

                    if filtered_members:
                        mem_df = pd.DataFrame(
                            [
                                {
                                    "Name": m.get("display_name") or "N/A",
                                    "Email": m["email"],
                                    "Role": [m["role"]],
                                    "Status": ["Active"] if bool(m.get("is_active", 0)) else ["Disabled"],
                                    "Joined (UTC)": m.get("assigned_at"),
                                    "Last Login (UTC)": m.get("last_login_at"),
                                }
                                for m in filtered_members
                            ]
                        )
                        mem_df["Joined (UTC)"] = pd.to_datetime(mem_df["Joined (UTC)"], utc=True, errors="coerce")
                        mem_df["Last Login (UTC)"] = pd.to_datetime(mem_df["Last Login (UTC)"], utc=True, errors="coerce")
                        st.dataframe(
                            mem_df,
                            column_config={
                                "Role": st.column_config.MultiselectColumn(
                                    "Role",
                                    options=list(VALID_ORG_ROLES),
                                    color=["#38BDF8", "#22C55E", "#64748B"],
                                ),
                                "Status": st.column_config.MultiselectColumn(
                                    "Status",
                                    options=["Active", "Disabled"],
                                    color=["#22C55E", "#EF4444"],
                                ),
                                "Joined (UTC)": st.column_config.DatetimeColumn("Joined (UTC)", format="YYYY-MM-DD HH:mm"),
                                "Last Login (UTC)": st.column_config.DatetimeColumn("Last Login (UTC)", format="YYYY-MM-DD HH:mm"),
                            },
                            hide_index=True,
                            alt="Organization members and RBAC roles",
                        )
                    else:
                        st.info("No members match the current search and filter criteria.", title="No matching members")
                else:
                    st.info("No database-backed members assigned to this organization yet.", title="No members found")

            # Role Reference Guide
            with st.expander("Role permissions reference", icon=":material/menu_book:"):
                rc_a, rc_b, rc_c = st.columns(3)
                with rc_a.container(border=True):
                    st.markdown(":blue-badge[:material/manage_accounts: organization_admin]")
                    st.caption("Full administration within this organization: manage members, roles, policies, audit logs, cases, IOCs, and reports. Cannot assign `platform_admin` or view other tenants.")
                with rc_b.container(border=True):
                    st.markdown(":green-badge[:material/shield_person: analyst]")
                    st.caption("Investigate emails, create cases, update verdicts/notes, correlate IOCs, and export reports. Cannot manage members, org settings, or view audit logs.")
                with rc_c.container(border=True):
                    st.markdown(":gray-badge[:material/visibility: viewer]")
                    st.caption("Strictly read-only access to organization cases, IOCs, and report exports. Cannot upload emails, change verdicts, or modify settings.")
                st.caption("Note: `platform_admin` is a platform-level attribute (`users.is_platform_admin`), not an assignable organization role.")

            # Add / Update / Remove controls
            with st.form("add_org_member_form", border=True):
                st.subheader("Add existing user to organization", anchor=False)
                st.caption("Self-service email invitations are not implemented. Users must authenticate via Auth0 once before being added by email.")
                add_c1, add_c2, add_c3 = st.columns([2.2, 1.2, 1], vertical_alignment="bottom")
                add_email = add_c1.text_input("User email", key="add_member_email", placeholder="user@example.com")
                add_role = add_c2.selectbox("Organization role", options=list(VALID_ORG_ROLES), index=1, key="add_member_role")
                add_submitted = add_c3.form_submit_button("Add member", type="primary", icon=":material/person_add:", width="stretch")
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
                    st.error(str(err), title="Add member failed")

            if members:
                member_by_id = {m["user_id"]: m for m in members}
                member_labels = {m["user_id"]: f"{m['email']} ({m['role']})" for m in members}
                member_ids = list(member_labels.keys())

                act_left, act_right = st.columns(2)
                with act_left.container(border=True):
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
                    if st.button(
                        "Review & update role",
                        icon=":material/manage_accounts:",
                        width="stretch",
                        key="open_role_change_dialog_btn",
                    ):
                        target = member_by_id[upd_uid]
                        if str(target["role"]) == upd_role:
                            st.info(f"{target['email']} already holds the `{upd_role}` role.", title="No change")
                        else:
                            _confirm_role_change_dialog(
                                auth_ctx=auth_ctx,
                                target_user_id=upd_uid,
                                target_email=str(target["email"]),
                                current_role=str(target["role"]),
                                new_role=upd_role,
                                org_name=org_name_disp,
                                db_path=active_db_path,
                            )

                with act_right.container(border=True):
                    st.subheader("Remove organization membership", anchor=False)
                    rem_uid = st.selectbox(
                        "Member to remove",
                        options=member_ids,
                        format_func=lambda uid: member_labels.get(uid, uid),
                        key="member_to_remove_select",
                    )
                    st.caption("Removes access immediately while keeping historical investigations and audit logs intact.")
                    if st.button(
                        "Remove member",
                        icon=":material/person_remove:",
                        width="stretch",
                        key="open_remove_member_dialog_btn",
                    ):
                        target = member_by_id[rem_uid]
                        _confirm_remove_member_dialog(
                            auth_ctx=auth_ctx,
                            target_user_id=rem_uid,
                            target_email=str(target["email"]),
                            target_role=str(target["role"]),
                            org_name=org_name_disp,
                            db_path=active_db_path,
                        )

    # Tab 3: Pending Users Access Queue (platform_admin only)
    if auth_ctx.is_platform_admin:
        with admin_tabs[tab_idx]:
            tab_idx += 1
            with st.card("Users awaiting organization access", icon=":material/person_add:"):
                st.caption(
                    "Shows verified Auth0 accounts with zero organization memberships. "
                    "Approve assigns the user to the active organization; Reject deactivates the unassigned account."
                )
                if not pending_users:
                    st.info(
                        "No verified Auth0 accounts are currently waiting for organization access.",
                        title="Queue is empty",
                    )
                else:
                    st.caption(f"Approving a user assigns them to **{org_name_disp}** (`{org_slug_disp}`).")
                    for p_user in pending_users:
                        with st.container(border=True):
                            pc1, pc2, pc3, pc4 = st.columns([2.6, 1.3, 1.2, 1.0], vertical_alignment="bottom")
                            with pc1:
                                st.markdown(f"**{p_user.get('display_name') or p_user['email']}** &nbsp; :orange-badge[Awaiting assignment]")
                                st.caption(f"`{p_user['email']}` · Last login: `{p_user.get('last_login_at') or 'N/A'}`")
                            chosen_role = pc2.selectbox(
                                "Role",
                                options=list(VALID_ORG_ROLES),
                                index=1,
                                key=f"pending_role_{p_user['id']}",
                            )
                            if pc3.button(
                                "Approve & add",
                                type="primary",
                                icon=":material/check:",
                                width="stretch",
                                key=f"approve_user_{p_user['id']}",
                            ):
                                try:
                                    add_organization_member(
                                        auth_ctx,
                                        user_email=p_user["email"],
                                        role=chosen_role,
                                        db_path=active_db_path,
                                    )
                                    st.cache_data.clear()
                                    st.success(f"Approved {p_user['email']} as '{chosen_role}' in {org_name_disp}.")
                                    st.rerun()
                                except (AuthorizationError, ValueError) as err:
                                    st.error(str(err), title="Approval failed")
                            if pc4.button(
                                "Reject",
                                icon=":material/block:",
                                width="stretch",
                                key=f"reject_user_{p_user['id']}",
                            ):
                                try:
                                    reject_unassigned_user_as_platform_admin(
                                        auth_ctx,
                                        target_user_id=p_user["id"],
                                        db_path=active_db_path,
                                    )
                                    st.cache_data.clear()
                                    st.success(f"Rejected and deactivated {p_user['email']}.")
                                    st.rerun()
                                except (AuthorizationError, ValueError) as err:
                                    st.error(str(err), title="Reject failed")

        # Tab 4: Platform Tenants (platform_admin only)
        with admin_tabs[tab_idx]:
            tab_idx += 1
            with st.card("Platform administration (organizations)", icon=":material/domain:"):
                if orgs_overview:
                    cols_per_row = min(len(orgs_overview), 3)
                    for row_start in range(0, len(orgs_overview), cols_per_row):
                        row_orgs = orgs_overview[row_start : row_start + cols_per_row]
                        t_cols = st.columns(cols_per_row)
                        for t_col, tenant in zip(t_cols, row_orgs):
                            with t_col.container(border=True):
                                st.markdown(f"**{tenant['name']}**")
                                st.caption(f"Slug: `{tenant['slug']}` · ID: `{tenant['id'][:14]}...`")
                                intel_b = (
                                    ":green-badge[:material/public: Intel Allowed]"
                                    if bool(tenant.get("allow_external_intel"))
                                    else ":gray-badge[:material/shield_lock: Offline]"
                                )
                                status_b = (
                                    ":blue-badge[:material/check_circle: Active]"
                                    if bool(tenant.get("is_active", 1))
                                    else ":red-badge[:material/block: Inactive]"
                                )
                                st.markdown(f"{status_b} {intel_b}")
                                tc1, tc2 = st.columns(2)
                                tc1.metric("Members", int(tenant.get("member_count", 0)), border=False)
                                tc2.metric("Cases", int(tenant.get("case_count", 0)), border=False)
                                if st.button(
                                    "Manage",
                                    key=f"manage_tenant_btn_{tenant['id']}",
                                    icon=":material/tune:",
                                    width="stretch",
                                ):
                                    _manage_tenant_dialog(auth_ctx, tenant, active_db_path)

                with st.form("create_org_platform_form", border=True):
                    st.subheader("Create tenant organization", anchor=False)
                    new_org_name = st.text_input("Organization name", key="plat_org_name")
                    new_org_slug = st.text_input("Organization slug", key="plat_org_slug")
                    new_auth0_id = st.text_input("Auth0 Organization ID (optional)", key="plat_org_auth0")
                    new_org_intel = st.toggle("Allow external intel lookups", value=False, key="plat_org_intel")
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
                        st.error(str(err), title="Organization creation failed")


# -----------------------------
# AUDIT LOGS PAGE
# -----------------------------
elif page == "Audit Logs":
    al_hdr_l, al_hdr_r = st.columns([3.2, 1.1], vertical_alignment="center")
    with al_hdr_l:
        st.header("Audit logs", icon=":material/receipt_long:", anchor=False)
        st.caption("Immutable, append-only record of security events, administrative actions, and access decisions.")
    with al_hdr_r:
        live_audit = st.toggle(
            "Live auto-refresh (30s)",
            value=False,
            key="audit_live_refresh_toggle",
            help="Streams new sign-ins, denied RBAC attempts, and policy events every 30 seconds without reloading the page.",
        )

    if not has_permission(auth_ctx.role, "view_audit_logs"):
        st.error("Administrator privileges are required to view audit logs.", title="Access denied")
        st.stop()

    selected_window = str(st.session_state.get("audit_date_range") or "All time")
    st.markdown(
        f":blue-badge[:material/corporate_fare: {auth_ctx.organization_name}] &nbsp; "
        f"{_role_badge_md(auth_ctx.role, auth_ctx.is_platform_admin)} &nbsp; "
        f":gray-badge[:material/date_range: {selected_window}] &nbsp; "
        f":green-badge[:material/lock: Append-only / Read-only]"
    )

    if live_audit:
        _render_audit_feed_live(auth_ctx, active_org_id, active_db_key, active_db_path)
    else:
        _render_audit_feed_body(auth_ctx, active_org_id, active_db_key, active_db_path)

# -----------------------------
# USER PROFILE & SETTINGS PAGE
# -----------------------------
elif page == "Profile":
    pf_l, pf_r = st.columns([3.2, 1], vertical_alignment="center")
    with pf_l:
        st.header("User profile & settings", icon=":material/manage_accounts:", anchor=False)
        st.caption("View your verified identity, organization memberships, session security, and workspace preferences.")
    with pf_r:
        st.button(
            "Back to Dashboard",
            key="profile_back_dashboard_btn",
            icon=":material/arrow_back:",
            width="stretch",
            on_click=_clear_active_view,
        )

    is_oidc_mode = auth_ctx.auth_mode == "oidc"
    db_user: dict[str, Any] | None = None
    if is_oidc_mode and auth_ctx.auth0_sub:
        try:
            from src.case_store import get_user_by_sub

            db_user = get_user_by_sub(auth_ctx.auth0_sub, db_path=active_db_path)
        except Exception:
            db_user = None

    raw_picture = str(getattr(st.user, "picture", "") or "").strip() if is_oidc_mode else ""
    safe_picture_url = raw_picture if raw_picture.lower().startswith("https://") else ""
    email_verified_raw = getattr(st.user, "email_verified", None) if is_oidc_mode else None
    exp_raw = getattr(st.user, "exp", None) if is_oidc_mode else None
    exp_display = "Not provided by identity claim"
    if isinstance(exp_raw, (int, float)):
        try:
            exp_display = datetime.fromtimestamp(float(exp_raw), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except (OSError, OverflowError, ValueError):
            exp_display = "Unavailable"

    prof_name = (auth_ctx.display_name or "").strip() or "Not provided"
    prof_email = (auth_ctx.email or "").strip() or "Not provided"
    initials = _extract_initials(prof_name if prof_name != "Not provided" else "", prof_email)
    acct_status = (
        ("Active" if bool(db_user.get("is_active", 1)) else "Disabled")
        if db_user is not None
        else ("Local workstation" if not is_oidc_mode else "Unavailable")
    )
    provider_label = "Auth0 (OIDC)" if is_oidc_mode else "Local development mode"

    # Profile Overview Hero Card
    with st.card("Account profile", icon=":material/account_circle:"):
        av_col, info_col = st.columns([0.9, 4.1], vertical_alignment="center")
        with av_col:
            if safe_picture_url:
                st.image(safe_picture_url, width=84, alt="Authenticated user profile photo")
            else:
                st.markdown(
                    f"""
                    <div style="width:76px;height:76px;border-radius:50%;background:rgba(56,189,248,0.16);
                    border:2px solid #38BDF8;display:flex;align-items:center;justify-content:center;
                    font-size:26px;font-weight:700;color:#E2E8F0;letter-spacing:0.04em;" aria-label="User initials avatar">
                    {html.escape(initials)}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        with info_col:
            st.markdown(f"### {html.escape(prof_name)}")
            ver_badge = (
                ":green-badge[:material/verified: Email verified]"
                if email_verified_raw is True
                else (
                    ":orange-badge[:material/warning: Email unverified]"
                    if email_verified_raw is False
                    else ":gray-badge[:material/info: Verification not reported]"
                )
            )
            status_badge = (
                ":green-badge[:material/check_circle: Active]"
                if acct_status == "Active"
                else (
                    ":red-badge[:material/block: Disabled]"
                    if acct_status == "Disabled"
                    else f":blue-badge[:material/computer: {acct_status}]"
                )
            )
            st.markdown(
                f"{_role_badge_md(auth_ctx.role, auth_ctx.is_platform_admin)} &nbsp; "
                f"{status_badge} &nbsp; {ver_badge} &nbsp; "
                f":blue-badge[:material/shield: {provider_label}]"
            )
            st.caption(f"Email: `{prof_email}`")

        st.table(
            {
                ":material/person: Display name": prof_name,
                ":material/mail: Email address": prof_email,
                ":material/verified_user: Authentication provider": provider_label,
                ":material/check_circle: Account status": acct_status,
                ":material/corporate_fare: Current organization": f"{auth_ctx.organization_name} ({auth_ctx.organization_slug})",
                ":material/badge: Current role": auth_ctx.role,
                ":material/calendar_today: Account created (UTC)": str((db_user or {}).get("created_at") or "Not available"),
                ":material/login: Last sign-in (UTC)": str((db_user or {}).get("last_login_at") or "Not available"),
            },
            border="horizontal",
        )

    sec_col, org_col = st.columns(2, vertical_alignment="top")

    # Account & Security Information Card
    with sec_col.card("Account & security", icon=":material/security:"):
        st.markdown(
            f"- **Identity provider:** {provider_label}\n"
            f"- **Email verification:** {'Verified by Auth0' if email_verified_raw is True else ('Unverified' if email_verified_raw is False else 'Not reported in current mode')}\n"
            f"- **Session status:** {'Authenticated' if auth_ctx.authenticated else 'Not authenticated'}\n"
            f"- **Session expiration (UTC):** `{exp_display}`"
        )
        st.info(
            "Passwords, MFA, and account recovery are managed directly by **Auth0**. "
            "VPhishing never stores passwords and never displays access tokens, refresh tokens, or client secrets.",
            title="Credential management",
        )
        if is_oidc_mode:
            if st.button("Sign out", key="profile_sign_out_btn", icon=":material/logout:", type="primary", width="stretch"):
                _clear_tenant_session_state(clear_auth_tracking=True)
                st.logout()
        else:
            st.caption("Local workstation development mode: configure Auth0 OIDC in `.streamlit/secrets.toml` to enable sign-out.")

    # Organization & Memberships Card
    with org_col.card("Organization & memberships", icon=":material/corporate_fare:"):
        intel_state = "Allowed" if auth_ctx.allow_external_intel else "Offline only"
        st.markdown(
            f"**Current organization:** `{auth_ctx.organization_name}` (`{auth_ctx.organization_slug}`)  \n"
            f"**Current role:** {_role_badge_md(auth_ctx.role, auth_ctx.is_platform_admin)}  \n"
            f"**External threat intel policy:** `{intel_state}`"
        )
        if auth_ctx.memberships:
            mem_rows = [
                {
                    "Organization": m.get("organization_name") or m.get("organization_id"),
                    "Slug": m.get("organization_slug") or "N/A",
                    "Role": m.get("role") or "viewer",
                    "Active": "Yes" if m.get("organization_id") == auth_ctx.organization_id else "No",
                }
                for m in auth_ctx.memberships
            ]
            st.dataframe(
                pd.DataFrame(mem_rows),
                hide_index=True,
                alt="Organizations and roles assigned to the current authenticated user",
            )
            if is_oidc_mode and len(auth_ctx.memberships) > 1 and not getattr(st.user, "org_id", None):
                st.caption("Use the **Switch organization** dropdown in the bottom-left sidebar to switch between your authorized organizations.")
        else:
            st.caption("No additional organization memberships are assigned to this account.")

        st.caption(
            "Roles and organization memberships are managed by your Organization Administrator and enforced server-side. "
            "They cannot be modified from your profile page."
        )

    # Persistent Preferences & Settings Card
    with st.card("Preferences & settings", icon=":material/tune:"):
        if not is_oidc_mode:
            st.markdown("**Local development analyst handle**")
            st.caption(
                f"Current handle: `{st.session_state.get('analyst_handle', 'local-analyst')}` — "
                "update it in the bottom-left sidebar profile card."
            )
        st.markdown("**Theme & appearance**")
        st.caption(
            "Use Streamlit's built-in **⋮ → Settings → Choose app theme** menu to toggle between dark SOC navy and light mode "
            "(configured in `.streamlit/config.toml`)."
        )
        if auth_ctx.user_id:
            prefs = get_user_preferences(auth_ctx, db_path=active_db_path)
            with st.form("user_preferences_form", border=False):
                pf1, pf2 = st.columns(2)
                pref_range = pf1.selectbox(
                    "Default date range",
                    options=list(VALID_DATE_RANGES),
                    index=VALID_DATE_RANGES.index(prefs["default_date_range"])
                    if prefs["default_date_range"] in VALID_DATE_RANGES
                    else 0,
                    key="pref_default_date_range",
                )
                pref_tz = pf2.selectbox(
                    "Preferred display timezone",
                    options=list(VALID_TIMEZONES),
                    index=VALID_TIMEZONES.index(prefs["timezone_name"])
                    if prefs["timezone_name"] in VALID_TIMEZONES
                    else 0,
                    key="pref_timezone_name",
                )
                pref_email_alerts = st.toggle(
                    "Opt in to email security alerts",
                    value=bool(prefs["email_alerts_enabled"]),
                    key="pref_email_alerts",
                    help="Stored in your database profile. Outbound SMTP email delivery requires external mail server configuration.",
                )
                pref_high_only = st.toggle(
                    "High / Critical alerts only",
                    value=bool(prefs["high_risk_alerts_only"]),
                    key="pref_high_risk_only",
                )
                pref_saved = st.form_submit_button("Save preferences", type="primary", icon=":material/save:")
            if pref_saved:
                try:
                    update_user_preferences(
                        auth_ctx,
                        default_date_range=pref_range,
                        timezone_name=pref_tz,
                        email_alerts_enabled=pref_email_alerts,
                        high_risk_alerts_only=pref_high_only,
                        db_path=active_db_path,
                    )
                    st.success("Preferences saved to your account profile.")
                except (AuthorizationError, ValueError) as pref_err:
                    st.error(str(pref_err), title="Could not save preferences")
        else:
            st.caption(
                "Persistent database-backed preferences (default date range, timezone, and alert opt-ins) "
                "are active once signed in via Auth0 with a database user account."
            )


# -----------------------------
# FOOTER
# -----------------------------
st.space("small")
st.caption("VPhishing | Defensive SOC Email Triage & Threat Intelligence Platform")
