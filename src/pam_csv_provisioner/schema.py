"""CSV loading and schema checks."""
import csv
import datetime as dt
import io
from dataclasses import dataclass

REQUIRED = ["account_name", "asset_name", "network_address", "platform", "role", "access_policy", "privileged"]
OPTIONAL = ["expires_on"]


@dataclass
class Issue:
    line: int
    severity: str  # error | warning
    code: str
    message: str


@dataclass
class Row:
    line: int
    account_name: str
    asset_name: str
    network_address: str
    platform: str
    role: str
    access_policy: str
    privileged: bool
    expires_on: str = ""

    def account_attrs(self):
        return {"role": self.role, "access_policy": self.access_policy,
                "privileged": self.privileged, "expires_on": self.expires_on}

    def asset_attrs(self):
        return {"network_address": self.network_address, "platform": self.platform}


def parse_date(s):
    return dt.date.fromisoformat(s)


def load_csv_text(text):
    """Return (rows, issues). Structural problems yield issues, never exceptions."""
    issues, rows = [], []
    reader = csv.DictReader(io.StringIO(text))
    header = [h.strip() for h in (reader.fieldnames or [])]
    missing = [c for c in REQUIRED if c not in header]
    if missing:
        return [], [Issue(1, "error", "SCHEMA_COLUMNS", "missing columns: " + ", ".join(missing))]
    unknown = [h for h in header if h not in REQUIRED + OPTIONAL]
    if unknown:
        issues.append(Issue(1, "warning", "SCHEMA_EXTRA_COLUMNS", "ignored columns: " + ", ".join(unknown)))
    for rec in reader:
        line = reader.line_num
        vals = {k.strip(): (v or "").strip() for k, v in rec.items() if k}
        bad = False
        for c in REQUIRED:
            if not vals.get(c):
                issues.append(Issue(line, "error", "SCHEMA_EMPTY", "empty value for '%s'" % c))
                bad = True
        priv = vals.get("privileged", "").lower()
        if priv and priv not in ("true", "false"):
            issues.append(Issue(line, "error", "SCHEMA_BOOL", "privileged must be true/false"))
            bad = True
        exp = vals.get("expires_on", "")
        if exp:
            try:
                parse_date(exp)
            except ValueError:
                issues.append(Issue(line, "error", "SCHEMA_DATE", "expires_on must be YYYY-MM-DD"))
                bad = True
        if not bad:
            rows.append(Row(line, vals["account_name"], vals["asset_name"], vals["network_address"],
                            vals["platform"], vals["role"], vals["access_policy"], priv == "true", exp))
    return rows, issues
