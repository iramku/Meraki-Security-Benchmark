"""Dashboard organization settings and administrator accounts."""

import ipaddress
from datetime import datetime, timezone

from ..client import Fetch
from ..model import Config, Row, Status, make_row_id

FAMILY = "Dashboard"
ORG_SCOPE_ID = "organization"
ORG_SCOPE = "Organization"
# MFA for these accounts is handled by Cisco's sign-on service and is not reported by Dashboard.
SECUREX = "Cisco SecureX Sign-On"

Result = tuple[Status, str, str]  # status, evidence, reason


def evaluate_portal(
    org: dict, login: Fetch, saml: Fetch, snmp: Fetch, org_info: Fetch, admins: Fetch,
    cfg: Config, now: datetime, *, net_names: dict[str, str] | None = None,
) -> list[Row]:
    rows: list[Row] = []

    def add(check_id: str, result: Result, scope_id: str = ORG_SCOPE_ID, scope: str = ORG_SCOPE):
        status, evidence, reason = result
        rows.append(Row(
            row_id=make_row_id(str(org["id"]), scope_id, check_id),
            org=org["name"], scope=scope, family=FAMILY, check_id=check_id,
            evidence=evidence, status=status, reason=reason,
        ))

    def from_object(fetch: Fetch, what: str, checks):
        problem = _problem(fetch, what, dict)
        for check_id, evaluate in checks:
            add(check_id, problem or evaluate(fetch.data))

    from_object(login, "login security settings", (
        ("two_factor_enforced", lambda d: _enforced(d, "enforceTwoFactorAuth")),
        ("strong_passwords", lambda d: (
            Status.INFO,
            "enforced by Meraki for all organizations; the API field is deprecated and always true", "")),
        ("password_length", lambda d: _password_length(d, cfg)),
        ("password_expiry", _password_expiry),
        ("password_reuse", _password_reuse),
        ("lockout", lambda d: _limit(
            d, "enforceAccountLockout", "accountLockoutAttempts", cfg.lockout_max, "attempts")),
        ("idle_timeout", lambda d: _limit(
            d, "enforceIdleTimeout", "idleTimeoutMinutes", cfg.idle_timeout_max, "min")),
        ("login_ip_ranges", _login_ip_ranges),
        ("api_ip_restrictions", _api_ip_restrictions),
    ))
    from_object(saml, "SAML settings", (("saml", _saml),))
    from_object(snmp, "SNMP settings", (("snmp_v2c", _snmp),))
    from_object(org_info, "organization details", (("api_enabled", _api_enabled),))

    problem = _problem(admins, "administrators", list)
    if not problem:
        if not admins.data:
            problem = _not_assessed("administrator list was empty")
        elif not all(isinstance(a, dict) for a in admins.data):
            problem = _not_assessed("administrator list contained an unexpected entry")
    if problem:
        for check_id in ("admin_2fa", "inactive_admin", "full_admin_count", "admin_api_keys"):
            add(check_id, problem)
        return rows

    add("full_admin_count", _full_admin_count(admins.data))
    add("admin_api_keys", _admin_api_keys(admins.data))
    seen: dict[str, int] = {}
    for admin in sorted(admins.data, key=lambda a: (_name(a), str(a.get("id") or ""))):
        key = str(admin.get("id") or admin.get("email") or _name(admin))
        seen[key] = seen.get(key, 0) + 1
        scope_id = f"admin:{key}" if seen[key] == 1 else f"admin:{key}#{seen[key]}"
        scope = f"Admin: {_name(admin)}"
        if admin.get("email"):
            scope += f" ({admin['email']})"
        add("admin_2fa", _admin_2fa(admin, net_names or {}), scope_id, scope)
        add("inactive_admin", _inactive_admin(admin, cfg, now, net_names or {}), scope_id, scope)
    return rows


def _not_assessed(why: str) -> Result:
    return Status.NOT_ASSESSED, why, why


def _problem(fetch: Fetch, what: str, expected: type) -> Result | None:
    if not fetch.ok:
        return _not_assessed(f"could not read {what}: {fetch.error}")
    if not isinstance(fetch.data, expected):
        return _not_assessed(f"unexpected response for {what}")
    return None


def _missing(field: str) -> Result:
    return _not_assessed(f"{field} was not returned")


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _on_off(value: bool) -> str:
    return "on" if value else "off"


def _enforced(data: dict, field: str) -> Result:
    value = data.get(field)
    if not isinstance(value, bool):
        return _missing(field)
    if value:
        return Status.PASS, f"{field}: on", ""
    return Status.FAIL, f"{field}: off", "setting is not enforced"


def _limit(data: dict, flag: str, field: str, maximum: int, unit: str) -> Result:
    enforced = data.get(flag)
    if not isinstance(enforced, bool):
        return _missing(flag)
    threshold = f"threshold: {maximum} {unit} or less"
    if not enforced:
        return Status.FAIL, f"not enforced ({threshold})", "setting is not enforced"
    value = data.get(field)
    if not _is_int(value):
        return _missing(field)
    evidence = f"{value} {unit} ({threshold})"
    if value > maximum:
        return Status.FAIL, evidence, f"above the limit of {maximum} {unit}"
    return Status.PASS, evidence, ""


def _password_length(data: dict, cfg: Config) -> Result:
    value = data.get("minimumPasswordLength")
    if not _is_int(value):
        return _missing("minimumPasswordLength")
    evidence = f"{value} characters (threshold: {cfg.min_password_length} or more)"
    if value < cfg.min_password_length:
        return Status.FAIL, evidence, f"shorter than {cfg.min_password_length} characters"
    return Status.PASS, evidence, ""


def _password_expiry(data: dict) -> Result:
    enforced = data.get("enforcePasswordExpiration")
    if not isinstance(enforced, bool):
        return _missing("enforcePasswordExpiration")
    if not enforced:
        return Status.INFO, "not enforced", ""
    return Status.INFO, f"enforced, {data.get('passwordExpirationDays', 'unknown')} days", ""


def _password_reuse(data: dict) -> Result:
    enforced = data.get("enforceDifferentPasswords")
    if not isinstance(enforced, bool):
        return _missing("enforceDifferentPasswords")
    if not enforced:
        return Status.INFO, "not enforced", ""
    return Status.INFO, f"enforced, last {data.get('numDifferentPasswords', 'unknown')} passwords", ""


# Field names checked on 2026-12-16 against
# https://developer.cisco.com/meraki/api-v1/get-organization-login-security/
def _login_ip_ranges(data: dict) -> Result:
    result = _enforced(data, "enforceLoginIpRanges")
    if result[0] != Status.PASS:
        return result
    return _restricted_to(data.get("loginIpRanges"), "loginIpRanges", "Dashboard login IP ranges: on",
                          "logins are allowed from any address")


def _api_ip_restrictions(data: dict) -> Result:
    api = data.get("apiAuthentication")
    restrictions = api.get("ipRestrictionsForKeys") if isinstance(api, dict) else None
    enabled = restrictions.get("enabled") if isinstance(restrictions, dict) else None
    if not isinstance(enabled, bool):
        return _missing("apiAuthentication.ipRestrictionsForKeys.enabled")
    if not enabled:
        return Status.FAIL, "API key IP restrictions: off", "API keys can be used from any address"
    return _restricted_to(restrictions.get("ranges"), "apiAuthentication.ipRestrictionsForKeys.ranges",
                          "API key IP restrictions: on", "API keys can be used from any address")


def _networks(entry) -> list | None:
    """An address, CIDR or first-last range as networks, or None if it cannot be read."""
    if not isinstance(entry, str):
        return None
    text = entry.strip()
    if text.lower() == "any":
        return [ipaddress.ip_network("0.0.0.0/0")]
    try:
        if "-" in text:
            first, last = (ipaddress.ip_address(part.strip()) for part in text.split("-"))
            return list(ipaddress.summarize_address_range(first, last))
        return [ipaddress.ip_network(text, strict=False)]
    except (ValueError, TypeError):
        return None


def _restricted_to(ranges, field: str, evidence: str, open_reason: str) -> Result:
    if not isinstance(ranges, list) or not ranges:
        return _not_assessed(f"{evidence}; {field} was not returned or is empty")
    evidence += "; ranges: " + ", ".join(str(r).strip() for r in ranges)
    parsed = [_networks(r) for r in ranges]
    networks = [n for group in parsed if group for n in group]
    for version in (4, 6):
        merged = ipaddress.collapse_addresses(n for n in networks if n.version == version)
        if any(n.prefixlen == 0 for n in merged):
            return Status.FAIL, evidence, f"restriction is on but {open_reason}"
    if None in parsed:
        return _not_assessed(f"{evidence}; an entry in {field} could not be read")
    return Status.PASS, evidence, ""


def _saml(data: dict) -> Result:
    enabled = data.get("enabled")
    if not isinstance(enabled, bool):
        return _missing("enabled")
    return Status.INFO, f"SAML SSO: {_on_off(enabled)}", ""


def _snmp(data: dict) -> Result:
    # Only the two flags are read: this response also carries the community string.
    v2c, v3 = data.get("v2cEnabled"), data.get("v3Enabled")
    if not isinstance(v2c, bool):
        return _missing("v2cEnabled")
    evidence = f"v2c: {_on_off(v2c)}"
    if isinstance(v3, bool):
        evidence += f", v3: {_on_off(v3)}"
    if v2c:
        return Status.FAIL, evidence, "SNMP v2c is unencrypted"
    return Status.PASS, evidence, ""


def _api_enabled(data: dict) -> Result:
    api = data.get("api")
    enabled = api.get("enabled") if isinstance(api, dict) else None
    if not isinstance(enabled, bool):
        return _missing("api.enabled")
    return Status.INFO, f"Dashboard API: {_on_off(enabled)}", ""


def _name(admin: dict) -> str:
    return str(admin.get("name") or "(no name)")


def _full_admin_count(admins: list) -> Result:
    if any(not a.get("orgAccess") for a in admins):
        return _missing("orgAccess")
    full = sorted(_name(a) for a in admins if a["orgAccess"] == "full")
    evidence = f"{len(admins)} administrators, {len(full)} with full organization access"
    if full:
        evidence += ": " + ", ".join(full)
    return Status.INFO, evidence, ""


def _admin_api_keys(admins: list) -> Result:
    if any(not isinstance(a.get("hasApiKey"), bool) for a in admins):
        return _missing("hasApiKey")
    holders = sorted(_name(a) for a in admins if a["hasApiKey"])
    evidence = f"{len(holders)} of {len(admins)} administrators have an API key"
    if holders:
        evidence += ": " + ", ".join(holders)
    return Status.INFO, evidence, ""


def _admin_access(admin: dict, net_names: dict[str, str]) -> str:
    parts = [f"org access: {admin.get('orgAccess') or 'unknown'}"]
    for net in admin.get("networks") or []:
        parts.append(f"{net_names.get(net.get('id'), net.get('id'))} ({net.get('access')})")
    for tag in admin.get("tags") or []:
        parts.append(f"tag {tag.get('tag')} ({tag.get('access')})")
    return ", ".join(parts)


def _admin_2fa(admin: dict, net_names: dict[str, str]) -> Result:
    method = admin.get("authenticationMethod") or "unknown"
    enabled = admin.get("twoFactorAuthEnabled")
    detail = f"{_name(admin)}; {_admin_access(admin, net_names)}; sign-in: {method}"
    if enabled is True:
        return Status.PASS, f"{detail}; 2FA on", ""
    if method == SECUREX:
        return Status.INFO, detail, "MFA is handled by Cisco SecureX Sign-On and is not reported by Dashboard"
    if enabled is False:
        return Status.FAIL, f"{detail}; 2FA off", "administrator has no two-factor authentication"
    return Status.NOT_ASSESSED, f"{detail}; twoFactorAuthEnabled was not returned", "twoFactorAuthEnabled was not returned"


def _inactive_admin(admin: dict, cfg: Config, now: datetime, net_names: dict[str, str]) -> Result:
    limit = cfg.inactive_admin_days
    detail = f"{_name(admin)}; {_admin_access(admin, net_names)}; account status: {admin.get('accountStatus') or 'unknown'}"
    last = admin.get("lastActive")
    if not last:
        return (Status.FAIL, f"{detail}; no activity recorded (threshold: {limit} days)",
                "administrator has no recorded activity")
    try:
        seen_at = datetime.fromisoformat(last)
    except (TypeError, ValueError):
        return _not_assessed(f"{detail}; lastActive could not be parsed")
    if seen_at.tzinfo is None:
        seen_at = seen_at.replace(tzinfo=timezone.utc)
    age = (now - seen_at).days
    evidence = f"{detail}; last active {seen_at.date().isoformat()}, {age} days ago (threshold: {limit} days)"
    if age > limit:
        return Status.FAIL, evidence, f"inactive for more than {limit} days"
    return Status.PASS, evidence, ""
