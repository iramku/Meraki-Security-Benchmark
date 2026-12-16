"""The findings register: one xlsx per organization, written by `audit` and edited by the engineer."""

import re
from datetime import date
from pathlib import Path

from openpyxl import Workbook, load_workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Font
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from .catalog import CATALOG, GOVERN, MANUAL_VPN
from .model import Row, Status, make_row_id
from .pqc import PqcRow

FINDINGS, PQC, MANUAL, INVENTORY = "Findings", "PQC", "Manual checks", "Inventory"

FINDING_COLUMNS = (
    "ID", "Organization", "Scope", "Device family", "Check ID", "Check", "Evidence", "Status",
    "Severity", "800-53", "CSF 2.0", "Remediation", "Reason", "Acceptance reason",
)
PQC_COLUMNS = (
    "ID", "Organization", "Scope", "Cryptographic use", "Current", "Bucket", "HNDL exposure", "Action", "Source",
)
INVENTORY_COLUMNS = (
    "Organization", "Network", "Name", "Model", "Serial", "Product type", "Firmware",
    "End of sale", "End of support", "EOX status", "Subscription end",
)

_MAX_CELL = 32767  # Excel's limit for one cell
_TRUNCATED = " ... [truncated]"


def output_dir(root: Path, run_date: date, org_name: str, org_id: str) -> Path:
    # The org id keeps two organizations with the same name apart.
    name = re.sub(r"[^\w .-]", "_", org_name).strip(" .")[:80] or "organization"
    safe_id = re.sub(r"[^\w-]", "_", str(org_id))
    return Path(root) / run_date.isoformat() / f"{name}-{safe_id}"


def manual_rows(org: dict) -> list[Row]:
    rows = []
    for family, checks in (("Governance", GOVERN), ("VPN", MANUAL_VPN)):
        for check in checks:
            rows.append(Row(
                row_id=make_row_id(str(org["id"]), "organization", check.id),
                org=org["name"], scope="Organization", family=family, check_id=check.id,
                evidence="not observable through the Meraki API", status=Status.MANUAL, reason="",
            ))
    return rows


def _mapping(ids: tuple[str, ...]) -> str:
    return ", ".join(ids) + " (best-fit)"


def _finding_values(row: Row) -> list[str]:
    check = CATALOG[row.check_id]
    return [
        row.row_id, row.org, row.scope, row.family, row.check_id, check.name, row.evidence,
        Status(row.status).value, check.severity, _mapping(check.controls), _mapping(check.csf),
        check.remediation, row.reason, row.acceptance_reason,
    ]


def _fill(sheet, columns, records) -> None:
    for line, values in enumerate([columns, *records], 1):
        for column, value in enumerate(values, 1):
            text = ILLEGAL_CHARACTERS_RE.sub("", "" if value is None else str(value))
            if len(text) > _MAX_CELL:
                text = text[:_MAX_CELL - len(_TRUNCATED)] + _TRUNCATED
            if not text:
                continue
            cell = sheet.cell(row=line, column=column, value=text)
            # openpyxl makes a string starting with "=" a formula. These strings come from the API.
            cell.data_type = "s"
            if text[0] in "=+-@":
                cell.quotePrefix = True  # stays text if the engineer edits the cell in Excel
            if line == 1:
                cell.font = Font(bold=True)
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = f"A1:{get_column_letter(len(columns))}{len(records) + 1}"
    for column, title in enumerate(columns, 1):
        sheet.column_dimensions[get_column_letter(column)].width = max(14, len(title) + 4)


def _status_list(sheet, count: int) -> None:
    validation = DataValidation(
        type="list", formula1='"' + ",".join(s.value for s in Status) + '"', allow_blank=False,
        showErrorMessage=True,
    )
    column = get_column_letter(FINDING_COLUMNS.index("Status") + 1)
    validation.add(f"{column}2:{column}{max(count + 1, 2)}")
    sheet.add_data_validation(validation)


def write_register(directory: Path, rows: list[Row], pqc: list[PqcRow], inventory: list[dict]) -> Path:
    """Write a new register file and return its path. An existing register is never touched."""
    # Engineer answers attach by ID, so a reused ID is refused before anything is created.
    for kind, ids in (("findings", [r.row_id for r in rows]), ("PQC", [p.row_id for p in pqc])):
        repeated = sorted({i for i in ids if ids.count(i) > 1})
        if repeated:
            raise ValueError(f"duplicate row ID in {kind}: {', '.join(repeated[:5])}")

    manual = [r for r in rows if r.status == Status.MANUAL]
    findings = [r for r in rows if r.status != Status.MANUAL]

    book = Workbook()
    book.remove(book.active)
    for title, columns, records in (
        (FINDINGS, FINDING_COLUMNS, [_finding_values(r) for r in findings]),
        (PQC, PQC_COLUMNS, [[p.row_id, p.org, p.scope, p.crypto_use, p.current, p.bucket, p.hndl_exposure,
                             p.action, p.source] for p in pqc]),
        (MANUAL, FINDING_COLUMNS, [_finding_values(r) for r in manual]),
        (INVENTORY, INVENTORY_COLUMNS, [[d.get(c, "") for c in INVENTORY_COLUMNS] for d in inventory]),
    ):
        sheet = book.create_sheet(title)
        _fill(sheet, columns, records)
        if columns is FINDING_COLUMNS:
            _status_list(sheet, len(records))

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    number = 1
    while True:
        path = directory / ("register.xlsx" if number == 1 else f"register-{number}.xlsx")
        try:
            handle = open(path, "xb")  # exclusive: fails instead of overwriting
        except FileExistsError:
            number += 1
            continue
        try:
            with handle:
                book.save(handle)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return path


def _records(sheet, columns):
    """(Excel row number, {column: text}) for each non-empty data row, located by header name."""
    lines = sheet.iter_rows(values_only=True)
    header = list(next(lines, ()))
    missing = [c for c in columns if c not in header]
    if missing:
        raise ValueError(f"{sheet.title}: missing column(s) {', '.join(missing)}")
    index = {c: header.index(c) for c in columns}
    for number, values in enumerate(lines, 2):
        record = {c: "" if values[i] is None else str(values[i]) for c, i in index.items()}
        if any(record.values()):
            yield number, record


def read_register(path: Path) -> tuple[list[Row], list[PqcRow], list[dict]]:
    book = load_workbook(path)
    missing = [s for s in (FINDINGS, PQC, MANUAL, INVENTORY) if s not in book.sheetnames]
    if missing:
        raise ValueError(f"missing sheet(s) {', '.join(missing)}")

    def check_id(seen: set, title: str, number: int, row_id: str) -> None:
        if row_id in seen:
            raise ValueError(f"{title} row {number}: duplicate ID {row_id}")
        seen.add(row_id)

    rows: list[Row] = []
    seen: set[str] = set()
    for title in (FINDINGS, MANUAL):
        for number, r in _records(book[title], FINDING_COLUMNS):
            check_id(seen, title, number, r["ID"])
            # Case is forgiven: the engineer types these by hand.
            status = next((s for s in Status if s.value.casefold() == r["Status"].strip().casefold()), None)
            if status is None:
                raise ValueError(f"{title} row {number} (ID {r['ID']}): Status must be one of "
                                 + ", ".join(s.value for s in Status))
            rows.append(Row(r["ID"], r["Organization"], r["Scope"], r["Device family"], r["Check ID"],
                            r["Evidence"], status, r["Reason"], r["Acceptance reason"]))
    pqc, seen_pqc = [], set()
    for number, r in _records(book[PQC], PQC_COLUMNS):
        check_id(seen_pqc, PQC, number, r["ID"])
        pqc.append(PqcRow(*(r[c] for c in PQC_COLUMNS)))
    inventory = [r for _, r in _records(book[INVENTORY], INVENTORY_COLUMNS)]
    return rows, pqc, inventory
