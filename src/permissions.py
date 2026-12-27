"""Centralized RBAC role permissions and tenant authorization helpers."""

from __future__ import annotations

from typing import Any

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "platform_admin": frozenset(
        {
            "manage_organizations",
            "manage_platform_settings",
            "manage_members",
            "manage_org_settings",
            "view_audit_logs",
            "view_cases",
            "view_iocs",
            "investigate_email",
            "update_verdict",
            "run_external_intel",
            "export_reports",
        }
    ),
    "organization_admin": frozenset(
        {
            "manage_members",
            "manage_org_settings",
            "view_audit_logs",
            "view_cases",
            "view_iocs",
            "investigate_email",
            "update_verdict",
            "run_external_intel",
            "export_reports",
        }
    ),
    "analyst": frozenset(
        {
            "view_cases",
            "view_iocs",
            "investigate_email",
            "update_verdict",
            "run_external_intel",
            "export_reports",
        }
    ),
    "viewer": frozenset(
        {
            "view_cases",
            "view_iocs",
            "export_reports",
        }
    ),
}

PLATFORM_ONLY_ACTIONS: frozenset[str] = frozenset(
    {"manage_organizations", "manage_platform_settings"}
)


class AuthorizationError(PermissionError):
    """Raised when an authenticated principal lacks role or organization authorization."""


def has_permission(role: str, action: str) -> bool:
    """Return True when the given role authorizes the requested action."""
    return action in ROLE_PERMISSIONS.get((role or "").strip().lower(), frozenset())


def authorize_context_action(
    auth_ctx: Any,
    action: str,
    target_organization_id: str | None = None,
    effective_role_override: str | None = None,
) -> None:
    """Enforce role and tenant scope against an AuthContext."""
    if auth_ctx is None or not getattr(auth_ctx, "authenticated", False):
        raise AuthorizationError("Authentication is required for this operation.")

    is_platform_admin = bool(getattr(auth_ctx, "is_platform_admin", False))
    role = (effective_role_override or getattr(auth_ctx, "role", "") or "").strip().lower()

    if action in PLATFORM_ONLY_ACTIONS:
        if is_platform_admin or role == "platform_admin":
            return
        raise AuthorizationError(
            f"Platform administrator privileges are required for '{action}'."
        )

    active_org_id = (getattr(auth_ctx, "organization_id", "") or "").strip()
    if not active_org_id:
        raise AuthorizationError("Active organization context is missing.")

    requested_org = (target_organization_id or "").strip()
    if requested_org and requested_org != active_org_id:
        raise AuthorizationError(
            "Cross-organization access is denied: requested organization does not match active session."
        )

    if not has_permission(role, action):
        raise AuthorizationError(
            f"Role '{role}' is not authorized to perform '{action}'."
        )
