"""Authentication, Auth0 OIDC claim validation, and server-side tenant resolution."""

from __future__ import annotations

import importlib.util
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

try:
    from src.case_store import (
        DEFAULT_LOCAL_ORG_ID,
        accept_pending_invitations_for_user,
        assign_membership,
        create_organization,
        get_organization,
        get_organization_by_auth0_id,
        get_user_by_email,
        list_user_memberships,
        record_audit_event,
        upsert_user,
    )
    from src.migrations import DEFAULT_LOCAL_ORG_NAME, DEFAULT_LOCAL_ORG_SLUG
    from src.permissions import (
        PLATFORM_ONLY_ACTIONS,
        ROLE_PERMISSIONS,
        AuthorizationError,
        authorize_context_action,
        has_permission,
    )
except ImportError:
    from case_store import (
        DEFAULT_LOCAL_ORG_ID,
        accept_pending_invitations_for_user,
        assign_membership,
        create_organization,
        get_organization,
        get_organization_by_auth0_id,
        get_user_by_email,
        list_user_memberships,
        record_audit_event,
        upsert_user,
    )
    from migrations import DEFAULT_LOCAL_ORG_NAME, DEFAULT_LOCAL_ORG_SLUG
    from permissions import (
        PLATFORM_ONLY_ACTIONS,
        ROLE_PERMISSIONS,
        AuthorizationError,
        authorize_context_action,
        has_permission,
    )

OIDC_PLACEHOLDERS = frozenset(
    {
        "",
        "your-oidc-client-id",
        "your-oidc-client-secret",
        "your_auth0_client_id",
        "your_auth0_client_secret",
        "replace-with-a-long-random-secret",
        "replace_with_random_secret",
        "your-tenant.us.auth0.com",
        "https://your-tenant.us.auth0.com/.well-known/openid-configuration",
        "xxx",
    }
)


@dataclass(frozen=True)
class AuthContext:
    """Verified server-side user and active organization context."""

    authenticated: bool
    auth_mode: str
    user_id: str | None
    auth0_sub: str
    email: str
    display_name: str
    is_platform_admin: bool
    organization_id: str
    organization_name: str
    organization_slug: str
    allow_external_intel: bool
    role: str
    memberships: tuple[dict[str, Any], ...]


def has_real_oidc_value(value: Any) -> bool:
    """Return True if an OIDC configuration value is set and not a template placeholder."""
    if not value:
        return False
    text = str(value).strip().lower()
    if text in OIDC_PLACEHOLDERS:
        return False
    if "your-tenant" in text or "your-render-service" in text:
        return False
    return True


def detect_oidc_provider(auth_secrets: Mapping[str, Any] | None) -> tuple[bool, str | None]:
    """Detect whether flat [auth] or named [auth.auth0] OIDC config and Authlib are ready."""
    if importlib.util.find_spec("authlib") is None:
        return False, None

    if not auth_secrets or not isinstance(auth_secrets, Mapping):
        return False, None

    shared_ok = has_real_oidc_value(auth_secrets.get("cookie_secret")) and has_real_oidc_value(
        auth_secrets.get("redirect_uri")
    )
    if not shared_ok:
        return False, None

    provider_fields = ("client_id", "client_secret", "server_metadata_url")
    if all(has_real_oidc_value(auth_secrets.get(field)) for field in provider_fields):
        return True, None

    auth0_cfg = auth_secrets.get("auth0")
    if isinstance(auth0_cfg, Mapping) and all(
        has_real_oidc_value(auth0_cfg.get(field)) for field in provider_fields
    ):
        return True, "auth0"

    return False, None


def validate_oidc_claims(
    user_info: Mapping[str, Any],
    now_ts: float | None = None,
    auth_secrets: Mapping[str, Any] | None = None,
) -> tuple[bool, str]:
    """Validate OIDC/Auth0 ID token claims: sub, verified email, finite exp, optional iss/aud."""
    if not isinstance(user_info, Mapping):
        return False, "Malformed identity claims payload."

    if not user_info.get("is_logged_in"):
        return False, "User is not signed in."

    sub = str(user_info.get("sub") or "").strip()
    if not sub:
        return False, "Identity token is missing immutable subject claim (sub)."

    email = str(user_info.get("email") or "").strip().lower()
    if not email or "@" not in email:
        return False, "Identity token is missing a valid email address."

    if user_info.get("email_verified") is not True:
        return False, "Your email address must be verified by Auth0 before accessing VPhishing."

    exp = user_info.get("exp")
    if exp is None or isinstance(exp, bool):
        return False, "Identity token is missing expiration claim (exp)."

    try:
        exp_ts = float(exp)
    except (TypeError, ValueError):
        return False, "Identity token expiration claim (exp) is invalid."

    if not math.isfinite(exp_ts):
        return False, "Identity token expiration claim (exp) must be finite."

    current_ts = time.time() if now_ts is None else float(now_ts)
    if exp_ts <= current_ts:
        return False, "Your sign-in session has expired. Please sign in again."

    # Optional defense-in-depth issuer and audience validation when claims & config exist
    cfg = auth_secrets or {}
    provider_cfg = cfg.get("auth0") if isinstance(cfg.get("auth0"), Mapping) else cfg
    expected_metadata_url = str(provider_cfg.get("server_metadata_url") or "").strip()
    expected_client_id = str(provider_cfg.get("client_id") or "").strip()

    iss_claim = user_info.get("iss")
    if iss_claim is not None and has_real_oidc_value(expected_metadata_url):
        iss_host = urlsplit(str(iss_claim).strip()).netloc.lower()
        meta_host = urlsplit(expected_metadata_url).netloc.lower()
        if not iss_host or iss_host != meta_host:
            return False, "Identity token issuer (iss) does not match configured Auth0 tenant."

    aud_claim = user_info.get("aud")
    if aud_claim is not None and has_real_oidc_value(expected_client_id):
        if isinstance(aud_claim, (list, tuple, set)):
            aud_matches = expected_client_id in [str(a).strip() for a in aud_claim]
        else:
            aud_matches = str(aud_claim).strip() == expected_client_id
        if not aud_matches:
            return False, "Identity token audience (aud) does not match configured client_id."

    return True, ""


def check_oidc_discovery_reachable(
    auth_secrets: Mapping[str, Any] | None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Read-only check verifying Auth0 OIDC discovery metadata and JWKS URI are reachable."""
    cfg = auth_secrets or {}
    provider_cfg = cfg.get("auth0") if isinstance(cfg.get("auth0"), Mapping) else cfg
    metadata_url = str(provider_cfg.get("server_metadata_url") or "").strip()
    if not has_real_oidc_value(metadata_url):
        return {"reachable": False, "reason": "server_metadata_url is not configured."}
    if not metadata_url.lower().startswith("https://"):
        return {"reachable": False, "reason": "server_metadata_url must use HTTPS."}
    try:
        import requests

        resp = requests.get(metadata_url, timeout=timeout)
        if resp.status_code != 200:
            return {"reachable": False, "reason": f"Discovery endpoint returned HTTP {resp.status_code}."}
        data = resp.json()
        jwks_uri = str(data.get("jwks_uri") or "")
        issuer = str(data.get("issuer") or "")
        jwks_ok = False
        if jwks_uri.lower().startswith("https://"):
            jwks_resp = requests.get(jwks_uri, timeout=timeout)
            jwks_ok = jwks_resp.status_code == 200 and bool(jwks_resp.json().get("keys"))
        return {
            "reachable": True,
            "issuer": issuer,
            "jwks_reachable": jwks_ok,
        }
    except Exception as exc:
        return {"reachable": False, "reason": f"Discovery check failed ({exc.__class__.__name__})."}


def resolve_oidc_auth_context(
    user_info: Mapping[str, Any],
    auth_secrets: Mapping[str, Any] | None = None,
    requested_organization_id: str | None = None,
    db_path: Path | None = None,
) -> tuple[AuthContext | None, str]:
    """Resolve authenticated Auth0 claims to a DB user, active organization, and role.

    Security invariant (Safeguard #1): requested_organization_id is ONLY honored if it matches
    an active membership already stored server-side for the verified user (or platform admin).
    """
    claims_ok, claim_err = validate_oidc_claims(user_info, auth_secrets=auth_secrets)
    if not claims_ok:
        return None, claim_err

    sub = str(user_info["sub"]).strip()
    email = str(user_info["email"]).strip().lower()
    display_name = str(user_info.get("name") or email).strip()
    auth0_org_claim = str(user_info.get("org_id") or "").strip() or None

    cfg = auth_secrets or {}
    allowed_analysts = {
        str(a).strip().lower()
        for a in (cfg.get("allowed_analysts") or [])
        if str(a).strip()
    }
    platform_admin_emails = {
        str(a).strip().lower()
        for a in (cfg.get("platform_admin_emails") or [])
        if str(a).strip()
    }

    # Prevent account-hijack or unhandled crash when an email belongs to another Auth0 sub
    existing_by_email = get_user_by_email(email, db_path=db_path)
    if existing_by_email and existing_by_email.get("auth0_sub") != sub:
        record_audit_event(
            action="login_denied",
            actor_email=email,
            actor_user_id=existing_by_email["id"],
            outcome="denied",
            details={"reason": "auth0_sub_email_conflict"},
            db_path=db_path,
        )
        return None, (
            "An account with this email is already bound to a different Auth0 identity subject."
        )

    user = upsert_user(
        auth0_sub=sub,
        email=email,
        display_name=display_name,
        is_platform_admin=(email in platform_admin_emails),
        db_path=db_path,
    )
    if not bool(user.get("is_active", 1)):
        record_audit_event(
            action="login_denied",
            actor_email=email,
            actor_user_id=user["id"],
            outcome="denied",
            details={"reason": "user_inactive"},
            db_path=db_path,
        )
        return None, "Your VPhishing account is disabled. Contact your administrator."

    is_platform_admin = bool(user.get("is_platform_admin")) or (email in platform_admin_emails)

    # Auto-accept any pending admin-created organization invitations for this verified email
    accepted_invites = accept_pending_invitations_for_user(user["id"], email, db_path=db_path)
    if accepted_invites:
        record_audit_event(
            action="org_invitation_accepted",
            actor_email=email,
            actor_user_id=user["id"],
            resource_type="invitation",
            outcome="success",
            details={"accepted_count": accepted_invites},
            db_path=db_path,
        )

    # Reject outsiders early when a single-tenant allowlist is configured and user has no DB memberships
    memberships = list_user_memberships(user["id"], db_path=db_path)
    if allowed_analysts and not memberships and email not in allowed_analysts and not is_platform_admin:
        record_audit_event(
            action="login_denied",
            actor_email=email,
            actor_user_id=user["id"],
            outcome="denied",
            details={"reason": "not_in_allowed_analysts"},
            db_path=db_path,
        )
        return None, "Your account is not listed in the authorized SOC analysts allowlist."

    # Single-tenant transition compatibility: bootstrap membership in default workspace
    # ONLY when the user was explicitly allowlisted via secrets and has zero memberships yet.
    if not memberships and (email in allowed_analysts or is_platform_admin) and not auth0_org_claim:
        if get_organization(DEFAULT_LOCAL_ORG_ID, db_path=db_path) is None:
            create_organization(
                name=DEFAULT_LOCAL_ORG_NAME,
                slug=DEFAULT_LOCAL_ORG_SLUG,
                allow_external_intel=True,
                organization_id=DEFAULT_LOCAL_ORG_ID,
                db_path=db_path,
            )
        bootstrap_role = "organization_admin" if is_platform_admin else "analyst"
        assign_membership(DEFAULT_LOCAL_ORG_ID, user["id"], bootstrap_role, db_path=db_path)
        memberships = list_user_memberships(user["id"], db_path=db_path)

    if not memberships:
        record_audit_event(
            action="login_denied",
            actor_email=email,
            actor_user_id=user["id"],
            outcome="denied",
            details={"reason": "no_organization_membership", "auth0_org_id": auth0_org_claim},
            db_path=db_path,
        )
        return None, (
            "Your Auth0 identity is verified, but you do not have an active organization "
            "membership in VPhishing. Contact your organization administrator."
        )

    # If Auth0 Organizations supplied an org_id claim, bind strictly to that organization
    selected_membership: dict[str, Any] | None = None
    if auth0_org_claim:
        org_by_claim = get_organization_by_auth0_id(auth0_org_claim, db_path=db_path)
        if not org_by_claim or not bool(org_by_claim.get("is_active", 1)):
            record_audit_event(
                action="login_denied",
                actor_email=email,
                actor_user_id=user["id"],
                outcome="denied",
                details={"reason": "unknown_or_inactive_auth0_org", "auth0_org_id": auth0_org_claim},
                db_path=db_path,
            )
            return None, "Your Auth0 organization is not provisioned or is inactive in VPhishing."

        selected_membership = next(
            (m for m in memberships if m["organization_id"] == org_by_claim["id"]),
            None,
        )
        if selected_membership is None:
            record_audit_event(
                action="login_denied",
                actor_email=email,
                organization_id=org_by_claim["id"],
                actor_user_id=user["id"],
                outcome="denied",
                details={"reason": "missing_org_membership"},
                db_path=db_path,
            )
            return None, "You do not hold an active membership for this Auth0 organization."

        req_org = (requested_organization_id or "").strip()
        if req_org and req_org != org_by_claim["id"]:
            record_audit_event(
                action="login_denied",
                actor_email=email,
                organization_id=org_by_claim["id"],
                actor_user_id=user["id"],
                outcome="denied",
                details={"reason": "conflicting_org_context", "requested_org": req_org},
                db_path=db_path,
            )
            return None, "Requested organization conflicts with your verified Auth0 organization claim."
    else:
        # Honor requested_organization_id ONLY if present in server-side verified memberships
        req_org = (requested_organization_id or "").strip()
        if req_org:
            selected_membership = next(
                (m for m in memberships if m["organization_id"] == req_org),
                None,
            )
        if selected_membership is None:
            selected_membership = memberships[0]

    assert selected_membership is not None
    return (
        AuthContext(
            authenticated=True,
            auth_mode="oidc",
            user_id=user["id"],
            auth0_sub=sub,
            email=email,
            display_name=display_name,
            is_platform_admin=is_platform_admin,
            organization_id=selected_membership["organization_id"],
            organization_name=selected_membership["organization_name"],
            organization_slug=selected_membership["organization_slug"],
            allow_external_intel=bool(selected_membership["allow_external_intel"]),
            role=selected_membership["role"],
            memberships=tuple(memberships),
        ),
        "",
    )


def build_local_dev_context(analyst_handle: str = "local-analyst") -> AuthContext:
    """Build local-workstation development context (never used in production)."""
    clean_handle = (analyst_handle or "").strip() or "local-analyst"
    return AuthContext(
        authenticated=True,
        auth_mode="local_dev",
        user_id=None,
        auth0_sub="local|dev",
        email=clean_handle,
        display_name=clean_handle,
        is_platform_admin=False,
        organization_id=DEFAULT_LOCAL_ORG_ID,
        organization_name=DEFAULT_LOCAL_ORG_NAME,
        organization_slug=DEFAULT_LOCAL_ORG_SLUG,
        allow_external_intel=True,
        role="organization_admin",
        memberships=(),
    )
