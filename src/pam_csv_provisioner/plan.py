"""Desired-vs-current diff, plan rendering and idempotent apply."""
import datetime as dt
import json
from dataclasses import dataclass, field

ORDER = {"create_asset": 0, "update_asset": 1, "create_account": 2, "update_account": 3, "delete_account": 4}


@dataclass
class Action:
    op: str
    target: str
    attrs: dict = field(default_factory=dict)
    changes: dict = field(default_factory=dict)  # field -> [old, new]


def _norm(d):
    return {k: ("" if v is None else v) for k, v in d.items()}


def _diff(cur, want):
    cur, want = _norm(cur), _norm(want)
    return {k: [cur.get(k), v] for k, v in want.items() if cur.get(k) != v}


def build_plan(rows, adapter, prune=False):
    cur_assets, cur_accounts = adapter.list_assets(), adapter.list_accounts()
    actions, want_assets, want_accounts = [], {}, {}
    for r in rows:
        want_assets.setdefault(r.asset_name, r.asset_attrs())
        want_accounts[(r.asset_name, r.account_name)] = r.account_attrs()
    for name, attrs in want_assets.items():
        if name not in cur_assets:
            actions.append(Action("create_asset", name, attrs, {k: [None, v] for k, v in attrs.items()}))
        elif ch := _diff(cur_assets[name], attrs):
            actions.append(Action("update_asset", name, attrs, ch))
    for (asset, acct), attrs in want_accounts.items():
        tgt = "%s/%s" % (asset, acct)
        if (asset, acct) not in cur_accounts:
            actions.append(Action("create_account", tgt, attrs, {k: [None, v] for k, v in attrs.items()}))
        elif ch := _diff(cur_accounts[(asset, acct)], attrs):
            actions.append(Action("update_account", tgt, attrs, ch))
    if prune:
        for (asset, acct) in cur_accounts:
            if (asset, acct) not in want_accounts:
                actions.append(Action("delete_account", "%s/%s" % (asset, acct)))
    actions.sort(key=lambda a: ORDER[a.op])
    return actions


def render_diff(actions):
    if not actions:
        return "No changes: desired state already in place.\n"
    sym = {"create": "+", "update": "~", "delete": "-"}
    out = []
    for a in actions:
        out.append("%s %s %s" % (sym[a.op.split("_")[0]], a.op, a.target))
        for k, (old, new) in sorted(a.changes.items()):
            out.append("      %s: %r -> %r" % (k, old, new))
    return "\n".join(out) + "\n"


class AuditLog:
    """Append-only JSONL. Records what was done, never credentials."""

    def __init__(self, path=None):
        self.path, self.entries = path, []

    def record(self, action, status, dry_run, detail=""):
        e = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "op": action.op,
             "target": action.target, "status": status, "dry_run": dry_run, "detail": detail}
        self.entries.append(e)
        if self.path:
            with open(self.path, "a") as fh:
                fh.write(json.dumps(e) + "\n")


def apply_plan(actions, adapter, audit, dry_run=True):
    """Executes in order; stops at the first error. Returns (ok_count, error or None)."""
    ok = 0
    for a in actions:
        if dry_run:
            audit.record(a, "planned", True)
            continue
        try:
            asset, _, acct = a.target.partition("/")
            if a.op == "create_asset": adapter.create_asset(a.target, a.attrs)
            elif a.op == "update_asset": adapter.update_asset(a.target, a.attrs)
            elif a.op == "create_account": adapter.create_account(asset, acct, a.attrs)
            elif a.op == "update_account": adapter.update_account(asset, acct, a.attrs)
            elif a.op == "delete_account": adapter.delete_account(asset, acct)
        except Exception as e:
            audit.record(a, "error", False, "%s: %s" % (type(e).__name__, e))
            return ok, e
        audit.record(a, "ok", False)
        ok += 1
    return ok, None
