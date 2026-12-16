"""Syslog servers and alert recipients per network, plus the change log review reminder.

Field names checked on 2026-12-16 against:
- https://developer.cisco.com/meraki/api-v1/get-network-syslog-servers/ (marked deprecated in favor of
  GET /organizations/{organizationId}/devices/syslog/servers/byNetwork)
- https://developer.cisco.com/meraki/api-v1/get-network-alerts-settings/
"""

from ..client import Fetch
from ..model import Row, Status
from .mx import Result, _collector, _not_assessed, _problem

FAMILY = "Logging"
# Meraki documents syslog for MX, MR and MS. These product types are not among them, so a network
# made up only of them has no syslog check. Checked 2026-12-16:
# https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Operate_and_Maintain/Monitoring_and_Reporting/Syslog_Server_Overview_and_Configuration
# Anything else, including unknown or malformed productTypes, is assessed.
NO_SYSLOG_PRODUCT_TYPES = frozenset({"cellularGateway", "sensor", "systemsManager"})


def collect_logging(client, network: dict) -> dict[str, Fetch]:
    base = f"/networks/{network['id']}"
    return {
        "syslog": client.get(f"{base}/syslogServers"),
        "alerts": client.get(f"{base}/alerts/settings"),
    }


def evaluate_logging(org: dict, network: dict, syslog: Fetch, alerts: Fetch) -> list[Row]:
    add, rows = _collector(org, FAMILY)
    where = (str(network["id"]), network["name"])
    types = network.get("productTypes")
    if isinstance(types, list) and types and all(
            isinstance(t, str) and t in NO_SYSLOG_PRODUCT_TYPES for t in types):
        result = (Status.NOT_APPLICABLE,
                  f"product types {', '.join(types)}: not among the products Meraki documents syslog for", "")
    else:
        result = _syslog(syslog)
    add(*where, "syslog_server", result)
    add(*where, "alert_recipients", _alerts(alerts))
    return rows


def evaluate_logging_org(org: dict) -> list[Row]:
    add, rows = _collector(org, FAMILY)
    add("organization", "Organization", "change_log_review", (
        Status.MANUAL, "not observable from configuration",
        "confirm the Dashboard change log is reviewed on a defined schedule"))
    return rows


def _syslog(fetch: Fetch) -> Result:
    problem = _problem(fetch, "syslog servers")
    if problem:
        return problem
    servers = fetch.data.get("servers")
    if not isinstance(servers, list) or not all(
            isinstance(s, dict) and isinstance(s.get("host"), str) and s["host"].strip() for s in servers):
        return _not_assessed("syslog servers were not returned or are malformed")
    if not servers:
        return Status.FAIL, "0 syslog servers", "no syslog server is configured"
    described = []
    for server in servers:
        text = f"{server['host']}:{server.get('port', 'port not returned')}"
        roles = server.get("roles")
        if isinstance(roles, list) and roles and all(isinstance(r, str) for r in roles):
            text += f" ({', '.join(roles)})"
        described.append(text)
    return Status.PASS, f"{len(servers)} syslog server(s): " + "; ".join(described), ""


def _recipients(destinations, *, sms: bool) -> int | None:
    """Number of configured recipients, or None if the object cannot be read."""
    if not isinstance(destinations, dict):
        return None
    lists = ("emails", "httpServerIds") + (("smsNumbers",) if sms else ())
    flags = ("allAdmins", "snmp")
    if any(not isinstance(destinations.get(k), list) for k in lists):
        return None
    if any(type(destinations.get(k)) is not bool for k in flags):
        return None
    named = sum(1 for k in lists for v in destinations[k] if isinstance(v, str) and v.strip())
    return named + sum(destinations[k] for k in flags)


def _alerts(fetch: Fetch) -> Result:
    # Recipients are counted, never listed: they are email addresses and phone numbers.
    problem = _problem(fetch, "alert settings")
    if problem:
        return problem
    alerts = fetch.data.get("alerts")
    default = _recipients(fetch.data.get("defaultDestinations"), sms=False)
    if default is None or not isinstance(alerts, list) or not all(
            isinstance(a, dict) and type(a.get("enabled")) is bool for a in alerts):
        return _not_assessed("alert settings were not returned or are malformed")

    enabled = [a for a in alerts if a["enabled"]]
    own = [_recipients(a.get("alertDestinations"), sms=True) for a in enabled]
    evidence = f"{len(enabled)} of {len(alerts)} alert type(s) enabled; {default} default recipient(s)"
    if not enabled:
        return Status.FAIL, evidence, "no alert type is enabled, so no one is alerted"
    specific = sum(1 for n in own if n)
    evidence += f"; {specific} enabled alert type(s) with their own recipients"
    if default or specific:
        return Status.PASS, evidence, ""
    if None in own:
        return _not_assessed(f"{evidence}; alertDestinations was not returned or is malformed for an enabled alert")
    return Status.FAIL, evidence, "no alert recipient is configured"
