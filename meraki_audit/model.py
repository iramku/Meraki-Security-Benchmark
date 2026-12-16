"""Result model shared by evaluators and renderers."""

import hashlib
from dataclasses import dataclass, field
from enum import Enum


class Status(str, Enum):
    PASS = "Pass"
    FAIL = "Fail"
    MANUAL = "Manual"
    NOT_ASSESSED = "Not assessed"
    NOT_APPLICABLE = "Not applicable"
    INFO = "Info"
    RISK_ACCEPTED = "Risk accepted"


@dataclass
class Row:
    row_id: str
    org: str
    scope: str  # human-readable location; ids belong in row_id only
    family: str
    check_id: str
    evidence: str
    status: Status
    reason: str = ""
    acceptance_reason: str = ""  # written by the engineer only; never filled by the audit


def make_row_id(org_id: str, scope_id: str, check_id: str) -> str:
    key = "\x1f".join((org_id, scope_id, check_id))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


@dataclass
class Config:
    inactive_admin_days: int = 90
    idle_timeout_max: int = 15
    lockout_max: int = 5
    min_password_length: int = 15
    eos_warning_days: int = 365
    subscription_warning_days: int = 90
    min_supported_firmware: dict = field(default_factory=dict)
