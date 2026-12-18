import argparse
import datetime as dt
import sys
from pathlib import Path

from . import validate as V
from .adapters import InMemoryAdapter, SafeguardRestAdapter
from .explain import explain
from .llm import LLMClient
from .plan import AuditLog, apply_plan, build_plan, render_diff
from .schema import load_csv_text


def build_parser():
    p = argparse.ArgumentParser(prog="pam-csv-provisioner")
    p.add_argument("command", choices=["validate", "plan", "apply"])
    p.add_argument("csv")
    p.add_argument("--rules")
    p.add_argument("--today", help="YYYY-MM-DD override (testing)")
    p.add_argument("--adapter", choices=["memory", "safeguard"], default="memory")
    p.add_argument("--state", help="JSON state file for the memory adapter")
    p.add_argument("--prune", action="store_true", help="also delete managed accounts absent from the CSV")
    p.add_argument("--audit", help="JSONL audit file")
    p.add_argument("--no-ai", action="store_true")
    p.add_argument("--yes", action="store_true", help="required together with the 'apply' command")
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    today = dt.date.fromisoformat(a.today) if a.today else None
    rows, issues = load_csv_text(Path(a.csv).read_text())
    if rows:
        issues += V.validate(rows, V.load_rules(a.rules), today)
    if issues:
        print(explain(issues, LLMClient(enabled=not a.no_ai)))
    if V.has_errors(issues):
        print("\nvalidation failed: no plan produced", file=sys.stderr)
        return 1
    if a.command == "validate":
        print("validation OK (%d rows)" % len(rows))
        return 0
    state_path = Path(a.state) if a.state else None
    if a.adapter == "memory":
        adapter = InMemoryAdapter.load(state_path.read_text()) if state_path and state_path.exists() else InMemoryAdapter()
    else:
        adapter = SafeguardRestAdapter.from_env()
    actions = build_plan(rows, adapter, a.prune)
    print(render_diff(actions), end="")
    audit = AuditLog(a.audit)
    dry = not (a.command == "apply" and a.yes)
    if a.command == "apply" and not a.yes:
        print("dry-run only: pass --yes to apply", file=sys.stderr)
    ok, err = apply_plan(actions, adapter, audit, dry_run=dry)
    if err:
        print("error: %s" % err, file=sys.stderr)
        return 3
    if not dry and a.adapter == "memory" and state_path:
        state_path.write_text(adapter.dump())
    print("%s %d action(s)" % ("planned" if dry else "applied", len(actions)))
    return 0
