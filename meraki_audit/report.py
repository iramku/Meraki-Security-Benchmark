"""The client report: one self-contained HTML file rendered from a reviewed findings register.

Nothing here calls an API or a model, and the output depends only on the register's contents,
the logo and the output folder (the run date is read from its path).
"""

import base64
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import date
from html import escape
from pathlib import Path

from .catalog import AREAS, CATALOG
from .model import Row, Status
from .pqc import BUCKETS, FIX, NOT_ASSESSED, PqcRow

_STATUSES = {s.value.casefold(): s for s in Status}
_SEVERITIES = ("Critical", "High", "Medium", "Low")
_UNRATED = "Unrated"
_OTHER = "Other rows"


def _status(value) -> Status | None:
    text = value.value if isinstance(value, Status) else str(value)
    return _STATUSES.get(text.strip().casefold())


def validate(rows: list[Row]) -> list[str]:
    errors = []
    for row in sorted(rows, key=lambda r: r.row_id):
        status = _status(row.status)
        if status is None:
            errors.append(f"row {row.row_id}: status {str(row.status)!r} is not one of "
                          + ", ".join(s.value for s in Status))
        elif status is Status.RISK_ACCEPTED and not row.acceptance_reason.strip():
            errors.append(f"row {row.row_id}: Risk accepted needs text in the Acceptance reason column")
    orgs = sorted({r.org for r in rows})
    if len(orgs) > 1:
        errors.append("rows belong to more than one organization: " + ", ".join(orgs))
    return errors


@dataclass(frozen=True)
class Card:
    label: str
    value: str
    tone: str  # alert, warn, info or unknown


def _unknown(label: str) -> Card:
    return Card(label, "Not assessed", "unknown")


def _count_card(label: str, found: int, assessed: int, missing: int, tone: str, note: str = "") -> Card:
    """A count of problems. Zero is shown only when everything behind it was assessed."""
    if not assessed and not found or not found and missing:
        return _unknown(label)
    notes = ([f"{missing} not assessed"] if missing else []) + ([note] if note else [])
    value = f"{found} ({'; '.join(notes)})" if notes else str(found)
    return Card(label, value, tone if found else "info")


_PARTLY_READ = re.compile(r"allowedIps was not returned (?:or is empty )?for \d+")


def _unverified(row: Row, status: Status | None) -> bool:
    """Info rows that stand for a value the audit could not see."""
    return status is Status.INFO and (row.check_id == "admin_2fa" or "no end-of-support date" in row.evidence)


def _exposed(row: Row) -> int:
    match = re.match(r"(\d+) open to any source", row.evidence)
    return int(match.group(1)) if match else 1


def cards(rows: list[Row], pqc: list[PqcRow], inventory: list[dict]) -> list[Card]:
    status = [(row, _status(row.status)) for row in rows]
    counts = Counter(s for _, s in status)
    missing = counts[Status.NOT_ASSESSED]
    assessed = counts[Status.PASS] + counts[Status.FAIL] + counts[Status.RISK_ACCEPTED]

    def for_check(check_id: str, label: str, tone: str, weight=lambda row: 1) -> Card:
        mine = [(r, s) for r, s in status if r.check_id == check_id]
        found = sum(weight(r) for r, s in mine if s is Status.FAIL)
        accepted = sum(weight(r) for r, s in mine if s is Status.RISK_ACCEPTED)
        unknown = sum(1 for r, s in mine if s is Status.NOT_ASSESSED or _unverified(r, s))
        notes = [f"{accepted} risk accepted"] if accepted else []
        if check_id == "mx_port_forwards" and any(
                s in (Status.FAIL, Status.RISK_ACCEPTED) and _PARTLY_READ.search(r.evidence) for r, s in mine):
            if found:
                notes.append("partly not assessed")
            else:
                unknown += 1
        known = sum(1 for _, s in mine if s in (Status.PASS, Status.FAIL, Status.RISK_ACCEPTED))
        if mine and all(s is Status.NOT_APPLICABLE for _, s in mine):
            return Card(label, "Not applicable", "info")
        return _count_card(label, found, known, unknown, tone, "; ".join(notes))

    severe = sum(1 for r, s in status
                 if s is Status.FAIL and (r.check_id not in CATALOG or CATALOG[r.check_id].severity in ("Critical", "High")))
    out = [
        _count_card("Critical / high findings", severe, assessed, missing, "alert"),
        _count_card("Total findings", counts[Status.FAIL], assessed, missing, "alert"),
        for_check("admin_2fa", "Admins without 2FA", "alert"),
        for_check("mx_port_forwards", "Internet-exposed ports", "alert", _exposed),
        for_check("hardware_end_of_support", "Hardware past end of support", "alert"),
    ]

    buckets = Counter(p.bucket for p in pqc)
    out.append(_count_card("PQC: fix now", buckets[FIX], len(pqc) - buckets[NOT_ASSESSED],
                           buckets[NOT_ASSESSED], "warn"))

    network_rows = [r for r, _ in status if r.check_id in ("syslog_server", "alert_recipients")]
    networks = {r.scope for r in network_rows} - {"All networks"}
    if not networks:
        out.append(_unknown("Networks assessed"))
    else:
        # A network counts only if something in it, including its devices, got past Not assessed.
        read = {n for n in networks
                if any(s is not Status.NOT_ASSESSED and (r.scope == n or r.scope.startswith(n + " / "))
                       for r, s in status)}
        unread = len(networks) - len(read)
        incomplete = any(r.scope == "All networks" for r in network_rows)
        if not read:
            out.append(_unknown("Networks assessed"))
        else:
            notes = ([f"{unread} not assessed"] if unread else []) + (["list incomplete"] if incomplete else [])
            value = f"{len(read)} ({'; '.join(notes)})" if notes else str(len(read))
            out.append(Card("Networks assessed", value, "unknown" if notes else "info"))

    devices = [d for d in inventory if not str(d.get("Model", "")).startswith("Not assessed")]
    unread = len(inventory) - len(devices)
    if not devices:
        out.append(_unknown("Devices"))
    else:
        families = Counter(str(d.get("Product type") or "type not returned") for d in devices)
        value = f"{len(devices)} (" + ", ".join(f"{k} {n}" for k, n in sorted(families.items()))
        value += f"; {unread} not assessed)" if unread else ")"
        out.append(Card("Devices", value, "unknown" if unread else "info"))

    out.append(Card("Passed", str(counts[Status.PASS]), "info") if assessed else _unknown("Passed"))
    out.append(Card("Not assessed", str(missing), "unknown" if missing else "info") if rows
               else _unknown("Not assessed"))
    out.append(Card("Open manual items", str(counts[Status.MANUAL]), "warn" if counts[Status.MANUAL] else "info")
               if rows else _unknown("Open manual items"))

    ends = []
    for device in inventory:
        try:
            ends.append(date.fromisoformat(str(device.get("Subscription end", ""))))
        except ValueError:
            pass
    out.append(Card("Next subscription end", min(ends).isoformat(), "info") if ends
               else _unknown("Next subscription end"))
    return out


def _e(value) -> str:
    return escape("" if value is None else str(value))


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _area(row: Row) -> str:
    check = CATALOG.get(row.check_id)
    return check.area if check and check.area in AREAS else _OTHER


def _area_anchor(area: str) -> str:
    return "area-other" if area == _OTHER else "area-" + _slug(area)


def _severity(check_id: str) -> str:
    check = CATALOG.get(check_id)
    return check.severity if check else _UNRATED


def _rank(severity: str) -> int:
    return _SEVERITIES.index(severity) if severity in _SEVERITIES else -1


def _most_severe_first(rows: list[Row]) -> list[Row]:
    return sorted(rows, key=lambda r: _rank(_severity(r.check_id)))  # stable: keeps the existing order within a severity


def _display(check_id: str) -> tuple[str, str]:
    check = CATALOG.get(check_id)
    return (check.display_id, check.name) if check else (check_id, "Check not in the current catalog")


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def _table(headers: tuple[str, ...], records) -> str:
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in record) + "</tr>" for record in records)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _location(row: Row) -> str:
    reason = f'<span class="why">{_e(row.reason)}</span>' if row.reason.strip() else ""
    return f'<li><b>{_e(row.scope)}</b><span class="evidence">{_e(row.evidence)}</span>{reason}</li>'


_FAMILY_GROUPS = {"MX": "Firewalls", "Switch": "Switches", "Wireless": "Access points", "Camera": "Cameras"}
_OTHER_DEVICES = "Other devices"


def _locations(check_id: str, rows: list[Row]) -> str:
    """Lifecycle findings list their locations under a heading per device family."""
    check = CATALOG.get(check_id)
    if not check or check.area != "Lifecycle & Patching":
        return "<ul>" + "".join(_location(r) for r in rows) + "</ul>"
    out = ""
    for group in (*_FAMILY_GROUPS.values(), _OTHER_DEVICES):
        mine = [r for r in rows if _FAMILY_GROUPS.get(r.family, _OTHER_DEVICES) == group]
        if mine:
            out += f"<h5>{group} ({len(mine)})</h5><ul>" + "".join(_location(r) for r in mine) + "</ul>"
    return out


def _finding(check_id: str, rows: list[Row]) -> str:
    display_id, name = _display(check_id)
    severity = _severity(check_id)
    check = CATALOG.get(check_id)
    if check:
        what = _e(check.description)
        csf = "".join(f"<p><b>{_e(i)}</b> {_e(check.csf_text.get(i, ''))}</p>" for i in check.csf)
        controls = ""
        for i in check.controls:
            title, text = check.control_text.get(i, ("", ""))
            controls += f"<p><b>{_e(i)}</b> {_e(title)}" + (f'<span class="nist">{_e(text)}</span>' if text else "") + "</p>"
        fix = _e(check.remediation)
    else:
        what = f"Check ID {_e(check_id)} is not in the current catalog, so no description or mapping is available."
        csf = controls = "<p>Not mapped</p>"
        fix = "Review this row in the findings register."
    locations = _locations(check_id, rows)
    return f'''<article class="finding sev-{_slug(severity)}">
<header><span class="fid">{_e(display_id)}</span><h4>{_e(name)}</h4><span class="sev">{_e(severity)}</span></header>
<dl>
<dt>What it is</dt><dd>{what}</dd>
<dt>Where found</dt><dd>{locations}</dd>
<dt>CSF 2.0</dt><dd>{csf}</dd>
<dt>800-53 Mod</dt><dd>{controls}</dd>
<dt>Resolution</dt><dd>{fix}</dd>
</dl>
</article>'''


def _by_check(rows: list[Row]) -> list[tuple[str, list[Row]]]:
    grouped: dict[str, list[Row]] = {}
    for row in rows:
        grouped.setdefault(row.check_id, []).append(row)
    return sorted(grouped.items(), key=lambda kv: (_rank(_severity(kv[0])), _display(kv[0])[0]))


def _area_section(area: str, rows: list[Row]) -> str:
    counts = Counter(_status(r.status) for r in rows)
    fails = [r for r in rows if _status(r.status) is Status.FAIL]
    if rows:
        parts = [_plural(counts[Status.FAIL], "finding"), f"{counts[Status.PASS]} passed",
                 f"{counts[Status.NOT_ASSESSED]} not assessed", _plural(counts[Status.MANUAL], "open manual item")]
        if counts[Status.RISK_ACCEPTED]:
            parts.append(f"{counts[Status.RISK_ACCEPTED]} risk accepted")
        summary = ", ".join(parts)
    else:
        summary = "The register has no rows for this area. Nothing here was assessed."
    body = "".join(_finding(check_id, group) for check_id, group in _by_check(fails))
    if area == _OTHER:
        summary = "These rows carry a check ID that is not in the current catalog. " + summary
        rest = _most_severe_first([r for r in rows if _status(r.status) is not Status.FAIL])
        if rest:
            body += _table(("Check ID", "Status", "Where", "Evidence", "Reason"),
                           [(r.check_id, _status(r.status).value, r.scope, r.evidence, r.reason) for r in rest])
    return (f'<section class="area" id="{_area_anchor(area)}"><h3>{_e(area)}</h3>'
            f'<p class="counts">{_e(summary)}</p>{body}</section>')


_FUNCTIONS = (("GV", "Govern"), ("ID", "Identify"), ("PR", "Protect"), ("DE", "Detect"),
              ("RS", "Respond"), ("RC", "Recover"))


def _executive(rows: list[Row]) -> str:
    counts = Counter(_status(r.status) for r in rows)
    fails = [r for r in rows if _status(r.status) is Status.FAIL]
    severities = Counter(_severity(r.check_id) for r in fails)
    split = ", ".join(f"{severities[s]} {s.lower()}" for s in (*_SEVERITIES, _UNRATED) if severities[s])
    text = f"<p>The register holds {_plural(len(rows), 'result')}. {_plural(counts[Status.FAIL], 'result')} "
    text += f"{'is a finding' if counts[Status.FAIL] == 1 else 'are findings'}"
    text += f" ({_e(split)})." if split else "."
    text += (f" {counts[Status.PASS]} passed, {counts[Status.NOT_ASSESSED]} could not be assessed, "
             f"{counts[Status.MANUAL]} still need a manual answer and {counts[Status.RISK_ACCEPTED]} "
             "were accepted as risk.</p>")
    top = _by_check(fails)[:5]
    if top:
        text += "<p>Most severe findings:</p><ol>" + "".join(
            f"<li><b>{_e(_display(c)[0])}</b> {_e(_display(c)[1])} ({_e(_severity(c))}, "
            f"{_plural(len(group), 'location')})</li>" for c, group in top) + "</ol>"

    columns = (Status.FAIL, Status.PASS, Status.NOT_ASSESSED, Status.MANUAL, Status.RISK_ACCEPTED)
    by_function: dict[str, Counter] = {code: Counter() for code, _ in _FUNCTIONS}
    unmapped: Counter = Counter()
    for row in rows:
        check = CATALOG.get(row.check_id)
        if check is None:
            unmapped[_status(row.status)] += 1
            continue
        for code in {i.split(".")[0] for i in check.csf}:
            by_function[code][_status(row.status)] += 1
    records = [(f"{name} ({code})", *(by_function[code][s] for s in columns)) for code, name in _FUNCTIONS
               if sum(by_function[code].values())]
    if unmapped:
        records.append(("Not mapped", *(unmapped[s] for s in columns)))
    text += "<h3>Results by CSF 2.0 function</h3>"
    text += _table(("Function", *(s.value for s in columns)), records)
    text += ('<p class="note">Mappings are best-fit. A result mapped to two functions is counted in each. '
             "Info and Not applicable results are not shown in this table.</p>")
    return text


def _action_plan(rows: list[Row]) -> str:
    fails = _by_check([r for r in rows if _status(r.status) is Status.FAIL])
    out = ""
    for title, severities in (("Now", ("Critical", "High", _UNRATED)), ("Within 90 days", ("Medium",)),
                              ("Within 12 months", ("Low",))):
        items = [(c, g) for c, g in fails if _severity(c) in severities]
        out += f"<h3>{title}</h3>"
        if not items:
            out += "<p>No findings in this group.</p>"
            continue
        out += _table(("Finding", "Check", "Severity", "Locations", "Resolution"), [
            (_display(c)[0], _display(c)[1], _severity(c), len(g),
             CATALOG[c].remediation if c in CATALOG else "Review this row in the findings register.")
            for c, g in items])
    return out


def _pqc(pqc: list[PqcRow]) -> str:
    out = ("<p>Where the network uses cryptography that a future quantum computer could break, and what can be done "
           "about it. Stronger classical settings reduce exposure; they are not quantum resistant.</p>")
    if not pqc:
        return out + "<p>The register has no post-quantum rows. This was not assessed.</p>"
    buckets = [*BUCKETS, *sorted({p.bucket for p in pqc} - set(BUCKETS))]
    for bucket in buckets:
        items = sorted((p for p in pqc if p.bucket == bucket),
                       key=lambda p: {"High": 0, "Lower": 2}.get(p.hndl_exposure, 1))
        if items:
            out += f"<h3>{_e(bucket or 'No bucket recorded')} ({len(items)})</h3>"
            out += _table(("Where", "Use", "Current", "Harvest-now-decrypt-later exposure", "Action", "Source"), [
                (p.scope, p.crypto_use, p.current, p.hndl_exposure, p.action, p.source) for p in items])
    return out


def _open_items(rows: list[Row]) -> str:
    out = "<h3>Risk accepted</h3>"
    accepted = _most_severe_first([r for r in rows if _status(r.status) is Status.RISK_ACCEPTED])
    if accepted:
        out += "<p>These items were reviewed and accepted as exceptions. They are not counted as passed.</p>"
        out += _table(("Finding", "Check", "Severity", "Where", "Observed", "Reason"), [
            (*_display(r.check_id), _severity(r.check_id), r.scope, r.evidence, r.acceptance_reason) for r in accepted])
    else:
        out += "<p>No risk acceptances are recorded.</p>"
    out += "<h3>Open manual items</h3>"
    manual = _most_severe_first([r for r in rows if _status(r.status) is Status.MANUAL])
    if manual:
        out += "<p>These need an answer by interview or by hand. No result is claimed for them.</p>"
        out += _table(("Item", "Check", "Where", "Note"), [
            (*_display(r.check_id), r.scope, r.reason or r.evidence) for r in manual])
    else:
        out += "<p>No manual items are open.</p>"
    return out


def _scope(rows: list[Row]) -> str:
    out = """<ul>
<li>This assessment reads Meraki Dashboard configuration and records answers added by the reviewing engineer.
It tests only those NIST SP 800-53 Rev. 5 Moderate controls that Meraki configuration can partly evidence. It is not
a full 800-53 assessment or an authorization, and a passed check does not show that a control is fully implemented.</li>
<li>All CSF 2.0 and 800-53 mappings are best-fit. NIST text is excerpted from NIST CSWP 29 and SP 800-53 Rev. 5;
omitted text is marked with "...".</li>
<li>Thresholds that 800-53 leaves organization-defined use the assessment defaults, shown with the observed values.</li>
<li>Post-quantum readiness rows describe observed or unobservable cryptography. They make no claim that any
connection resists a quantum computer.</li>
<li>No configuration was tested by attempting to exploit it.</li>
</ul>"""
    out += "<h3>Not assessed</h3>"
    missing = _most_severe_first([r for r in rows if _status(r.status) is Status.NOT_ASSESSED])
    if missing:
        out += "<p>These checks could not be completed. They are neither passes nor findings.</p>"
        out += _table(("Item", "Check", "Where", "Why"), [
            (*_display(r.check_id), r.scope, r.reason or r.evidence) for r in missing])
    else:
        out += "<p>No rows are marked Not assessed.</p>"
    return out


def _nav_link(anchor: str, label: str, count: int = 0, sub: bool = False) -> str:
    badge = f'<span class="badge">{count}</span>' if count else ""
    css = ' class="sub"' if sub else ""
    return f'<a{css} href="#{anchor}"><span>{_e(label)}</span>{badge}</a>'


def _logo(logo_path: Path | None) -> str:
    if logo_path is not None:
        try:
            data = Path(logo_path).read_bytes()
        except OSError:
            data = b""
        mime = "image/png" if data.startswith(b"\x89PNG") else "image/jpeg" if data.startswith(b"\xff\xd8") else None
        if mime:
            encoded = base64.b64encode(data).decode("ascii")
            return f'<img class="logo" alt="Braden" src="data:{mime};base64,{encoded}">'
    print(f"Warning: no readable PNG or JPEG logo at {logo_path}; the report uses the text BRADEN instead.",
          file=sys.stderr)
    return '<div class="logo wordmark">BRADEN</div>'


def _assessed_on(out_path: Path) -> str:
    # `audit` writes to output/<run-date>/<organization>/, and the report sits beside the register.
    try:
        day = date.fromisoformat(Path(out_path).resolve().parent.parent.name)
    except ValueError:
        return "Assessment date not recorded"
    return f"{day:%B} {day.day}, {day.year}"


_CSS = """
:root { --red: #E31B23; --red-text: #C4141B; --ink: #231F20; --ground: #F3F2F2; --line: #DEDCDC; --muted: #5E595A; }
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body { margin: 0; background: var(--ground); color: var(--ink); font: 16px/1.55 Georgia, serif; }
h1, h2, h3, h4, h5, nav, th, .card, .badge, .fid, .sev, dt, .wordmark { font-family: Archivo, Helvetica, Arial, sans-serif; }
.layout { display: grid; grid-template-columns: 260px minmax(0, 1fr); }
nav { position: sticky; top: 0; align-self: start; max-height: 100vh; overflow-y: auto; padding: 24px 14px; font-size: 13.5px; }
nav a { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 7px 10px; min-height: 34px;
        color: var(--ink); text-decoration: none; font-weight: 600; border-left: 3px solid transparent; }
nav a.sub { padding-left: 24px; font-weight: 400; }
nav a:hover, nav a:focus-visible { background: #fff; border-left-color: var(--red); outline: none; }
.badge { flex: none; display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 24px;
         border-radius: 50%; background: #E31B23; color: #fff; font-size: 11px; font-weight: 700;
         -webkit-print-color-adjust: exact; print-color-adjust: exact; }
main { background: #fff; padding: 48px 56px 80px; border-top: 6px solid var(--red); min-width: 0; }
.masthead { padding-bottom: 28px; border-bottom: 1px solid var(--line); }
.logo { display: block; width: 210px; height: auto; margin-bottom: 28px; }
.wordmark { font-size: 40px; font-weight: 800; letter-spacing: .04em; border-bottom: 5px solid var(--red); width: max-content; }
h1 { font-size: 30px; letter-spacing: .06em; margin: 0 0 10px; line-height: 1.15; }
.client { font-size: 23px; margin: 0; color: var(--red-text); }
.date { margin: 4px 0 0; color: var(--muted); }
section { scroll-margin-top: 16px; }
h2 { font-size: 22px; margin: 48px 0 16px; padding-bottom: 8px; border-bottom: 3px solid var(--ink); }
h3 { font-size: 17px; margin: 32px 0 8px; }
.area h3 { color: var(--red-text); text-transform: uppercase; letter-spacing: .07em; font-size: 14px; }
.counts, .note { color: var(--muted); font-size: 14px; margin: 0 0 14px; }
.cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap: 12px; }
.card { padding: 14px 16px; background: var(--ground); border-top: 4px solid var(--ink); break-inside: avoid;
        -webkit-print-color-adjust: exact; print-color-adjust: exact; }
.card .label { display: block; font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); min-height: 2.6em; }
.card .value { display: block; font-size: 26px; font-weight: 700; line-height: 1.15; font-variant-numeric: tabular-nums; }
.card .value.long { font-size: 16px; line-height: 1.3; }
.card.alert { border-top-color: var(--red); }
.card.alert .value { color: var(--red-text); }
.card.warn { border-top-color: #D98A00; }
.card.unknown { border-top-color: #A8A3A4; }
.card.unknown .value { color: var(--muted); }
.finding { border: 1px solid var(--line); border-left: 5px solid var(--ink); margin: 0 0 18px; }
.finding.sev-critical, .finding.sev-high { border-left-color: var(--red); }
.finding.sev-medium { border-left-color: #D98A00; }
.finding header { display: flex; align-items: baseline; gap: 12px; padding: 11px 16px; background: var(--ground);
                  break-after: avoid; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
.finding h4 { margin: 0; font-size: 16px; flex: 1; }
.fid { font-size: 12.5px; font-weight: 700; color: var(--red-text); letter-spacing: .04em; white-space: nowrap; }
.sev { font-size: 11px; font-weight: 700; letter-spacing: .09em; text-transform: uppercase; }
.finding dl { display: grid; grid-template-columns: 124px minmax(0, 1fr); margin: 0; }
.finding dt { padding: 10px 8px 10px 16px; font-size: 11px; font-weight: 700; letter-spacing: .07em; text-transform: uppercase;
              color: var(--muted); border-top: 1px solid var(--line); }
.finding dd { margin: 0; padding: 9px 16px 9px 8px; border-top: 1px solid var(--line); font-size: 14.5px; overflow-wrap: anywhere; }
.finding dd p { margin: 0 0 7px; }
.finding dd p:last-child { margin-bottom: 0; }
.finding dd ul { list-style: none; margin: 0; padding: 0; }
.finding dd li + li { margin-top: 9px; }
.finding dd h5 { margin: 16px 0 6px; padding-bottom: 3px; font-size: 12px; letter-spacing: .06em; text-transform: uppercase;
                 border-bottom: 1px solid var(--line); break-after: avoid; }
.finding dd h5:first-child { margin-top: 0; }
.evidence, .why, .nist { display: block; }
.why { color: var(--red-text); }
.nist { color: var(--muted); font-style: italic; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 13.5px; }
th, td { text-align: left; vertical-align: top; padding: 7px 9px; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
th { font-size: 11px; letter-spacing: .06em; text-transform: uppercase; border-bottom: 2px solid var(--ink); overflow-wrap: normal; }
footer { margin-top: 48px; color: var(--muted); font-size: 13px; }
@media screen and (max-width: 820px) {
  .layout { display: block; }
  nav { position: static; max-height: none; }
  main { padding: 28px 18px 56px; }
  .finding dl { display: block; }
  .finding dd { border-top: 0; padding-left: 16px; }
}
@media print {
  @page { margin: 14mm 12mm; }
  nav { display: none; }
  .layout { display: block; }
  body { background: #fff; font-size: 11pt; }
  main { padding: 0; border-top: 0; }
  .cards { grid-template-columns: repeat(3, 1fr); }
  .scroll { overflow: visible; }
  table { font-size: 8.5pt; }
  th, td { padding: 4px 3px; }
  th { font-size: 6.5pt; letter-spacing: 0; }
  tr, li, .finding dd p { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
}
"""

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>Meraki Security Assessment - {client}</title>
<style>{css}</style>
</head>
<body>
<div class="layout">
<nav aria-label="Report sections">{nav}</nav>
<main>
<header class="masthead">
{logo}
<h1>MERAKI SECURITY ASSESSMENT</h1>
<p class="client">{client}</p>
<p class="date">{date}</p>
</header>
<section id="summary"><h2>Summary</h2><div class="cards">{cards}</div></section>
<section id="executive-summary"><h2>Executive summary</h2>{executive}</section>
<div id="findings"><h2>Findings</h2>
<p class="note">Grouped by assessment area, most severe first. CSF 2.0 and 800-53 mappings are best-fit.</p>
{areas}</div>
<section id="action-plan"><h2>Action plan</h2>{plan}</section>
<section id="post-quantum"><h2>Post-quantum readiness</h2>{pqc}</section>
<section id="risk-accepted"><h2>Risk accepted &amp; open items</h2>{open_items}</section>
<section id="scope"><h2>Scope and limitations</h2>{scope}</section>
<footer>Prepared by Braden from the reviewed findings register.</footer>
</main>
</div>
</body>
</html>
"""


def _sorted_rows(rows: list[Row]) -> list[Row]:
    return sorted(rows, key=lambda r: (r.scope, r.check_id, r.evidence, r.row_id))


def build_report(rows: list[Row], pqc: list[PqcRow], inventory: list[dict], out_path: Path,
                 logo_path: Path | None) -> Path:
    """Render the report and return the path written: out_path, or out_path with -2, -3... if taken."""
    errors = validate(rows)
    orgs = {r.org for r in rows} | {p.org for p in pqc} | {str(d.get("Organization") or "") for d in inventory}
    orgs.discard("")
    if len(orgs) > 1 and not errors:
        errors.append("the register contains more than one organization: " + ", ".join(sorted(orgs)))
    if errors:
        raise ValueError("\n".join(errors))

    rows = _sorted_rows(rows)
    pqc = sorted(pqc, key=lambda p: (p.scope, p.crypto_use, p.current, p.row_id))
    by_area: dict[str, list[Row]] = {area: [] for area in AREAS}
    for row in rows:
        by_area.setdefault(_area(row), []).append(row)

    def fails(items: list[Row]) -> int:
        return sum(1 for r in items if _status(r.status) is Status.FAIL)

    nav = [_nav_link("summary", "Summary"), _nav_link("executive-summary", "Executive summary"),
           _nav_link("findings", "Findings", fails(rows))]
    nav += [_nav_link(_area_anchor(a), a, fails(items), sub=True) for a, items in by_area.items()]
    nav += [_nav_link("action-plan", "Action plan"),
            _nav_link("post-quantum", "Post-quantum readiness", sum(1 for p in pqc if p.bucket == FIX)),
            _nav_link("risk-accepted", "Risk accepted & open items"),
            _nav_link("scope", "Scope and limitations")]

    card_html = "".join(
        f'<div class="card {c.tone}"><span class="label">{_e(c.label)}</span>'
        f'<span class="value{" long" if len(c.value) > 12 else ""}">{_e(c.value)}</span></div>'
        for c in cards(rows, pqc, inventory))

    html = _PAGE.format(
        css=_CSS, nav="".join(nav), logo=_logo(logo_path),
        client=_e(min(orgs) if orgs else "Organization not recorded"), date=_e(_assessed_on(out_path)),
        cards=card_html, executive=_executive(rows),
        areas="".join(_area_section(a, items) for a, items in by_area.items()),
        plan=_action_plan(rows), pqc=_pqc(pqc), open_items=_open_items(rows), scope=_scope(rows),
    )
    data = html.encode("utf-8", errors="replace")

    out_path = Path(out_path)
    number = 1
    while True:
        path = out_path if number == 1 else out_path.with_name(f"{out_path.stem}-{number}{out_path.suffix}")
        try:
            handle = open(path, "xb")  # exclusive: fails instead of overwriting
        except FileExistsError:
            number += 1
            continue
        try:
            with handle:
                handle.write(data)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return path
