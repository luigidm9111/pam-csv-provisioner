"""Read-only parsing of generic directory exports (LDIF or CSV already derived from LDAP).

Nothing here talks to a directory server: the input is a file. Synthetic data only in the repo.
"""
import base64
import csv
import datetime as dt
import io
import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class AdUser:
    sam: str
    dn: str = ""
    enabled: bool = True
    last_logon: object = None  # datetime.date or None
    groups: list = field(default_factory=list)  # group CNs


@dataclass
class AdExport:
    users: list
    groups: dict  # cn -> list of member sam names (may be empty)
    has_group_entries: bool = False


def parse_ldif(text):
    """Return a list of entries, each {attr(lowercase): [values]}. Handles folding, comments, base64."""
    entries, cur, last = [], {}, None
    lines = text.replace("\r\n", "\n").split("\n")
    for ln in lines + [""]:
        if ln.startswith("#"):
            continue
        if ln.startswith(" ") and last is not None:
            cur[last][-1] += ln[1:]
            continue
        if not ln.strip():
            if cur:
                entries.append(cur)
            cur, last = {}, None
            continue
        if ":" not in ln:
            continue
        k, _, v = ln.partition(":")
        if v.startswith(":"):
            v = base64.b64decode(v[1:].strip()).decode("utf-8", "replace")
        else:
            v = v.strip()
        k = k.strip().lower()
        cur.setdefault(k, []).append(v)
        last = k
    return entries


def cn_of(dn):
    m = re.match(r"^\s*CN=((?:\\.|[^,])+)", dn, re.I)
    return m.group(1).replace("\\,", ",") if m else dn.strip()


def _date(s):
    s = (s or "").strip()
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def from_ldif(text):
    users, groups, has_groups = [], {}, False
    by_dn = {}
    for e in parse_ldif(text):
        classes = [c.lower() for c in e.get("objectclass", [])]
        dn = (e.get("dn") or [""])[0]
        if "group" in classes:
            has_groups = True
            groups[(e.get("cn") or [cn_of(dn)])[0]] = list(e.get("member", []))
        elif "user" in classes or "person" in classes:
            sam = (e.get("samaccountname") or [cn_of(dn)])[0]
            uac = int((e.get("useraccountcontrol") or ["512"])[0] or 512)
            u = AdUser(sam, dn, not (uac & 2), _date((e.get("lastlogon") or [""])[0]),
                       [cn_of(g) for g in e.get("memberof", [])])
            users.append(u)
            by_dn[dn.lower()] = u
    for g, members in list(groups.items()):  # member DNs -> sam names
        groups[g] = [by_dn[m.lower()].sam if m.lower() in by_dn else cn_of(m) for m in members]
    for u in users:  # memberOf is authoritative too
        for g in u.groups:
            groups.setdefault(g, [])
            if u.sam not in groups[g]:
                groups[g].append(u.sam)
    return AdExport(users, groups, has_groups)


def from_csv(text):
    """Columns: sAMAccountName, enabled, lastLogon, memberOf (DNs or CNs separated by ';')."""
    users, groups = [], {}
    for rec in csv.DictReader(io.StringIO(text)):
        low = {(k or "").strip().lower(): (v or "").strip() for k, v in rec.items()}
        sam = low.get("samaccountname", "")
        if not sam:
            continue
        gs = [cn_of(g) for g in low.get("memberof", "").split(";") if g.strip()]
        users.append(AdUser(sam, "", low.get("enabled", "true").lower() != "false", _date(low.get("lastlogon")), gs))
        for g in gs:
            groups.setdefault(g, []).append(sam)
    return AdExport(users, groups, False)


def load_export(path):
    text = Path(path).read_text(encoding="utf-8")
    return from_ldif(text) if str(path).lower().endswith(".ldif") else from_csv(text)
