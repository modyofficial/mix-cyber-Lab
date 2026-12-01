"""Role-based access control with strict tenant isolation. Deny by default."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet

READ = frozenset({"asset:read", "vuln:read", "ti:read", "siem:read", "rule:read",
                  "incident:read", "report:read", "compliance:read"})
_ANALYST = READ | {"asset:write", "vuln:write", "ti:write", "rule:write", "incident:write",
                   "scan:passive", "report:generate", "siem:ingest"}
_RESPONDER = _ANALYST | {"automation:run"}
_ADMIN_ONLY = {"org:manage", "user:manage", "apikey:manage", "integration:manage",
               "scan:active", "automation:approve", "compliance:write", "audit:read"}
_ADMIN = _RESPONDER | _ADMIN_ONLY
ROLES: Dict[str, FrozenSet[str]] = {
    "viewer": frozenset(READ),
    "auditor": frozenset(READ | {"audit:read"}),
    "analyst": frozenset(_ANALYST),
    "responder": frozenset(_RESPONDER),
    "admin": frozenset(_ADMIN),                       # never has scan:intrusive
    "owner": frozenset(_ADMIN | {"scan:intrusive"}),
}


class PermissionDenied(Exception):
    pass


@dataclass(frozen=True)
class Membership:
    user_id: str
    org_id: str
    role: str


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLES.get(role, frozenset())


def authorize(m: Membership, resource_org_id: str, permission: str) -> None:
    if m.org_id != resource_org_id:
        raise PermissionDenied("cross-tenant access denied")
    if not has_permission(m.role, permission):
        raise PermissionDenied(f"role {m.role!r} lacks {permission!r}")


def can_approve(requester_id: str, approver: Membership, org_id: str) -> bool:
    """Separation of duties for automation approval gates."""
    return (approver.user_id != requester_id and approver.org_id == org_id
            and has_permission(approver.role, "automation:approve"))
