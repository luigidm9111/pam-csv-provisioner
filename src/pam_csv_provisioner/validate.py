"""Configurable semantic rules (duplicates, naming, excessive privilege)."""
import datetime as dt
import json
import re
from collections import defaultdict
from pathlib import Path

from .schema import Issue, parse_date

DEFAULT_RULES = Path(__file__).parent / "data" / "default_rules.json"


def load_rules(path=None):
    return json.loads(Path(path or DEFAULT_RULES).read_text())


def validate(rows, rules, today=None):
    today = today or dt.date.today()
    out = []
    seen = {}
    asset_addr = {}
    per_asset = defaultdict(int)
    for r in rows:
        key = (r.asset_name, r.account_name)
        if key in seen:
            out.append(Issue(r.line, "error", "DUPLICATE",
                             "%s/%s already defined at line %d" % (key[0], key[1], seen[key])))
        else:
            seen[key] = r.line
            per_asset[r.asset_name] += 1
        if asset_addr.setdefault(r.asset_name, (r.network_address, r.platform, r.line))[:2] != (r.network_address, r.platform):
            out.append(Issue(r.line, "error", "ASSET_CONFLICT",
                             "asset '%s' declared with different address/platform at line %d" % (r.asset_name, asset_addr[r.asset_name][2])))
        for field, pat in rules.get("naming", {}).items():
            if not re.match(pat, getattr(r, field)):
                out.append(Issue(r.line, "error", "NAMING", "%s '%s' violates pattern %s" % (field, getattr(r, field), pat)))
        if rules.get("forbid_wildcards") and any("*" in v for v in (r.asset_name, r.account_name)):
            out.append(Issue(r.line, "error", "WILDCARD", "wildcards are not allowed in names"))
        if r.role not in rules.get("allowed_roles", [r.role]):
            out.append(Issue(r.line, "error", "ROLE_UNKNOWN", "role '%s' not in allowed list" % r.role))
        if r.access_policy not in rules.get("allowed_policies", [r.access_policy]):
            out.append(Issue(r.line, "error", "POLICY_UNKNOWN", "policy '%s' not in allowed list" % r.access_policy))
        if r.account_name in rules.get("generic_account_names", []):
            out.append(Issue(r.line, "warning", "GENERIC_ACCOUNT", "generic/shared-looking account name '%s'" % r.account_name))
        elevated = r.privileged or r.role in rules.get("privileged_roles", [])
        if elevated:
            need = rules.get("privileged_requires_policies")
            if need and r.access_policy not in need:
                out.append(Issue(r.line, "error", "PRIV_POLICY",
                                 "privileged access with policy '%s' (needs one of %s)" % (r.access_policy, "/".join(need))))
            if rules.get("privileged_requires_expiry"):
                if not r.expires_on:
                    out.append(Issue(r.line, "error", "PRIV_NO_EXPIRY", "privileged access without expiry"))
                else:
                    days = (parse_date(r.expires_on) - today).days
                    limit = rules.get("max_privileged_expiry_days")
                    if days < 0:
                        out.append(Issue(r.line, "warning", "EXPIRED", "expiry date already passed"))
                    elif limit and days > limit:
                        out.append(Issue(r.line, "error", "PRIV_LONG_EXPIRY",
                                         "privileged expiry in %d days exceeds %d" % (days, limit)))
    cap = rules.get("max_accounts_per_asset")
    for asset, n in per_asset.items():
        if cap and n > cap:
            out.append(Issue(asset_addr[asset][2], "warning", "TOO_MANY_ACCOUNTS", "asset '%s' has %d accounts (> %d)" % (asset, n, cap)))
    return out


def has_errors(issues):
    return any(i.severity == "error" for i in issues)
