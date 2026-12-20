"""Generic Active Directory advisor: read-only analysis of a directory export.

Input: an LDIF / CSV export (already derived from LDAP) and, optionally, the provisioning plan rows.
Output: findings (orphan accounts, empty groups, excessive privileges, plan mismatches).
Deterministic rules always run; an optional LLM layer only rewords the findings into a short brief.
It never writes to the directory and never changes the plan.
"""
import datetime as dt
import re
from dataclasses import dataclass

DEFAULTS = {
    "stale_days": 90,
    "max_pam_groups": 3,
    "privileged_groups": ["Domain Admins", "Enterprise Admins", "Administrators"],
    "group_pattern": r"^PAM-(?P<asset>[a-z0-9-]+)-(?P<role>viewer|operator|admin|auditor)$",
}
SEV = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    severity: str
    code: str
    subject: str
    message: str


def advise(export, rows=None, today=None, config=None):
    cfg = dict(DEFAULTS, **(config or {}))
    today = today or dt.date.today()
    pat = re.compile(cfg["group_pattern"], re.I)
    priv_groups = {g.lower() for g in cfg["privileged_groups"]}
    f = []
    users = {u.sam.lower(): u for u in export.users}

    if export.has_group_entries:
        for g, members in sorted(export.groups.items()):
            if not members:
                f.append(Finding("low", "EMPTY_GROUP", g, "group has no members: remove it or populate it"))

    for u in export.users:
        pam = [g for g in u.groups if pat.match(g)]
        if not u.enabled and (pam or any(g.lower() in priv_groups for g in u.groups)):
            f.append(Finding("high", "ORPHAN_ACCOUNT", u.sam, "disabled account still member of: " + ", ".join(sorted(u.groups))))
        elif u.enabled and u.last_logon and (today - u.last_logon).days > cfg["stale_days"] and u.groups:
            f.append(Finding("medium", "STALE_ACCOUNT", u.sam,
                             "no logon for %d days (last %s) but still in %d group(s)" % ((today - u.last_logon).days, u.last_logon, len(u.groups))))
        hit = [g for g in u.groups if g.lower() in priv_groups]
        if hit:
            f.append(Finding("high", "EXCESS_PRIVILEGE", u.sam, "member of built-in privileged group(s): " + ", ".join(hit)))
        if len(pam) > cfg["max_pam_groups"]:
            f.append(Finding("medium", "EXCESS_PRIVILEGE", u.sam, "member of %d PAM groups (limit %d)" % (len(pam), cfg["max_pam_groups"])))

    if rows is not None:
        want = {(r.account_name.lower(), r.asset_name.lower(), r.role) for r in rows}
        have = set()
        for u in export.users:
            if not u.enabled:
                continue
            for g in u.groups:
                m = pat.match(g)
                if m:
                    have.add((u.sam.lower(), m.group("asset").lower(), m.group("role").lower()))
        for acct in sorted({a for a, _, _ in want}):
            if acct not in users:
                f.append(Finding("high", "ORPHAN_ACCOUNT", acct, "in the provisioning plan but not found in the directory export"))
        for a, asset, role in sorted(want - have):
            if a in users:
                f.append(Finding("medium", "PLAN_MISMATCH", "%s@%s" % (a, asset),
                                 "plan grants '%s' but the directory has no matching group membership" % role))
        for a, asset, role in sorted(have - want):
            f.append(Finding("medium", "PLAN_MISMATCH", "%s@%s" % (a, asset),
                             "directory grants '%s' (group) but the plan has no such entitlement" % role))
    f.sort(key=lambda x: (SEV[x.severity], x.code, x.subject))
    return f


def render(findings):
    if not findings:
        return "No findings.\n"
    lines = ["%-6s %-16s %-22s %s" % (x.severity.upper(), x.code, x.subject, x.message) for x in findings]
    counts = {s: sum(1 for x in findings if x.severity == s) for s in SEV}
    lines.append("%d finding(s): %d high, %d medium, %d low" % (len(findings), counts["high"], counts["medium"], counts["low"]))
    return "\n".join(lines) + "\n"


def brief(findings, llm=None):
    """Short narrative. LLM when enabled; deterministic fallback otherwise (or on any LLM error)."""
    base = render(findings)
    if llm is None or not llm.enabled or not findings:
        return base
    try:
        txt = llm.chat("You are an IAM reviewer. Summarise these directory findings in at most 6 bullet points, "
                       "ordered by risk, suggesting one concrete action each. Do not invent facts.", base)
        return base + "\nAI brief:\n" + txt + "\n"
    except Exception as e:  # network, quota, malformed reply: rules output still stands
        return base + "\n(AI layer unavailable: %s; rules output only)\n" % type(e).__name__
