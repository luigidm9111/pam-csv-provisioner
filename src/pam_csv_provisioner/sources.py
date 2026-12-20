"""Source adapters: heterogeneous inputs -> the internal row schema.

Formats: csv (any column names via a mapping), json, ad (LDIF / CSV directory export).
Everything ends in `schema.load_csv_text`, so the same schema checks and validation rules apply
no matter where the data came from. Issue line numbers are record numbers + 1 (header = line 1).
"""
import csv
import datetime as dt
import io
import json
import re
from pathlib import Path

from . import adexport
from .schema import REQUIRED, OPTIONAL, Issue, load_csv_text

TRUE = {"true", "yes", "y", "1", "si", "x"}
FALSE = {"false", "no", "n", "0", ""}


class SourceError(ValueError):
    pass


def _scalar(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        return [_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    if v.lower() in ("true", "false"):
        return v.lower() == "true"
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    return v


def parse_mini_yaml(text):
    """Tiny YAML subset: nested `key:` maps by indentation, `key: value`, inline [a, b] lists, # comments."""
    items = []
    for raw in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if line.strip():
            items.append((len(line) - len(line.lstrip()), line.strip()))
    pos = 0

    def block(indent):
        nonlocal pos
        out = {}
        while pos < len(items) and items[pos][0] == indent:
            _, s = items[pos]
            if ":" not in s:
                raise SourceError("YAML subset: expected 'key: value', got %r" % s)
            k, _, v = s.partition(":")
            k = _scalar(k)
            pos += 1
            if v.strip():
                out[k] = _scalar(v)
            elif pos < len(items) and items[pos][0] > indent:
                out[k] = block(items[pos][0])
            else:
                out[k] = {}
        return out

    return block(items[0][0]) if items else {}


def load_mapping(path):
    text = Path(path).read_text(encoding="utf-8")
    if str(path).lower().endswith((".yaml", ".yml")):
        return parse_mini_yaml(text)
    return json.loads(text)


def _bool(v):
    s = str(v).strip().lower()
    if s in TRUE:
        return "true"
    if s in FALSE:
        return "false"
    return str(v)  # left as is: schema check will flag it


def normalize_records(records, mapping):
    """List of dicts with arbitrary keys -> list of canonical dicts (strings)."""
    cols = mapping.get("columns", {})
    defaults = mapping.get("defaults", {})
    vmap = {t: {str(k).lower(): v for k, v in m.items()} for t, m in mapping.get("value_map", {}).items()}
    lower = set(mapping.get("lowercase", ["account_name", "asset_name"]))
    priv_roles = set(mapping.get("privileged_roles", []))
    datefmt = mapping.get("date_format")
    out = []
    for rec in records:
        norm = {str(k).strip(): ("" if v is None else str(v).strip()) for k, v in rec.items()}
        row = {}
        for t in REQUIRED + OPTIONAL:
            v = norm.get(cols.get(t, t), "")
            if v == "":
                v = str(defaults.get(t, ""))
            if t in vmap and v.lower() in vmap[t]:
                v = str(vmap[t][v.lower()])
            if t in lower:
                v = v.lower()
            row[t] = v
        if row["privileged"] == "" and priv_roles:
            row["privileged"] = "true" if row["role"] in priv_roles else "false"
        elif row["privileged"] != "":
            row["privileged"] = _bool(row["privileged"])
        if datefmt and row["expires_on"]:
            try:
                row["expires_on"] = dt.datetime.strptime(row["expires_on"], datefmt).date().isoformat()
            except ValueError:
                pass  # schema check reports it
        out.append(row)
    return out


def records_to_csv_text(records):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=REQUIRED + OPTIONAL, lineterminator="\n")
    w.writeheader()
    w.writerows(records)
    return buf.getvalue()


def ad_to_records(export, mapping, today=None):
    """Directory export -> canonical records. A user gets an entitlement per group matching
    `group_pattern` (named groups `asset` and `role`). Disabled users are skipped."""
    today = today or dt.date.today()
    pat = re.compile(mapping.get("group_pattern", r"^PAM-(?P<asset>[a-z0-9-]+)-(?P<role>viewer|operator|admin|auditor)$"), re.I)
    assets = mapping.get("assets", {})
    defaults = mapping.get("defaults", {})
    policy_by_role = mapping.get("policy_by_role", {})
    priv_roles = set(mapping.get("privileged_roles", ["admin"]))
    days = int(mapping.get("privileged_expiry_days", 60))
    recs, skipped = [], []
    for u in export.users:
        if not u.enabled:
            skipped.append(u.sam)
            continue
        for g in u.groups:
            m = pat.match(g)
            if not m:
                continue
            asset, role = m.group("asset").lower(), m.group("role").lower()
            a = assets.get(asset, {})
            priv = role in priv_roles
            recs.append({
                "account_name": u.sam.lower(), "asset_name": asset,
                "network_address": a.get("network_address", ""),
                "platform": a.get("platform", defaults.get("platform", "")),
                "role": role,
                "access_policy": policy_by_role.get(role, defaults.get("access_policy", "standard")),
                "privileged": "true" if priv else "false",
                "expires_on": (today + dt.timedelta(days=days)).isoformat() if priv else ""})
    return recs, skipped


def detect_format(path):
    p = str(path).lower()
    if p.endswith(".json"):
        return "json"
    if p.endswith(".ldif"):
        return "ad"
    return "csv"


def load_source(path, fmt="auto", mapping=None, today=None):
    """Return (rows, issues) in the internal schema."""
    fmt = detect_format(path) if fmt == "auto" else fmt
    mapping = mapping or {}
    text = Path(path).read_text(encoding="utf-8")
    if fmt == "csv" and not mapping:
        return load_csv_text(text)
    if fmt == "csv":
        records = list(csv.DictReader(io.StringIO(text)))
        issues = []
    elif fmt == "json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            return [], [Issue(1, "error", "SOURCE_JSON", "invalid JSON: %s" % e.msg)]
        records = data.get("records") if isinstance(data, dict) else data
        if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
            return [], [Issue(1, "error", "SOURCE_JSON", "JSON must be a list of objects (or {\"records\": [...]})")]
        issues = []
    elif fmt == "ad":
        export = adexport.from_ldif(text) if str(path).lower().endswith(".ldif") else adexport.from_csv(text)
        records, skipped = ad_to_records(export, mapping, today)
        issues = [Issue(1, "warning", "SOURCE_DISABLED_USER", "skipped disabled user %s" % s) for s in skipped]
    else:
        raise SourceError("unknown source format: " + fmt)
    rows, schema_issues = load_csv_text(records_to_csv_text(normalize_records(records, mapping)))
    return rows, issues + schema_issues
