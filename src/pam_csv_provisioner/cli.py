import argparse
import datetime as dt
import sys
from pathlib import Path

from . import ad_advisor, adexport, sources
from . import validate as V
from .adapters import InMemoryAdapter, SafeguardRestAdapter
from .explain import explain
from .llm import LLMClient
from .plan import AuditLog, apply_plan, build_plan, render_diff


def build_parser():
    p = argparse.ArgumentParser(prog="pam-csv-provisioner")
    p.add_argument("command", choices=["validate", "plan", "apply", "normalize", "advise"])
    p.add_argument("csv", nargs="?", help="source file (CSV/JSON/LDIF); format auto-detected or --source-format")
    p.add_argument("--source-format", choices=["auto", "csv", "json", "ad"], default="auto")
    p.add_argument("--mapping", help="JSON/YAML mapping from source fields to the internal schema")
    p.add_argument("--ad-export", help="directory export (LDIF/CSV) for the read-only advisor")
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
    p = build_parser()
    a = p.parse_args(argv)
    if a.command != "advise" and not a.csv:
        p.error("the following arguments are required: csv")
    today = dt.date.fromisoformat(a.today) if a.today else None
    mapping = sources.load_mapping(a.mapping) if a.mapping else None
    rows, issues = sources.load_source(a.csv, a.source_format, mapping, today) if a.csv else (None, [])
    if a.command == "normalize":
        for i in issues:
            print("# %s %s: %s" % (i.severity, i.code, i.message), file=sys.stderr)
        print(sources.records_to_csv_text([{"account_name": r.account_name, "asset_name": r.asset_name,
              "network_address": r.network_address, "platform": r.platform, "role": r.role,
              "access_policy": r.access_policy, "privileged": str(r.privileged).lower(),
              "expires_on": r.expires_on} for r in rows]), end="")
        return 1 if V.has_errors(issues) else 0
    if a.command == "advise":
        if not a.ad_export:
            print("advise needs --ad-export", file=sys.stderr)
            return 2
        if V.has_errors(issues):
            print(explain(issues, LLMClient(enabled=not a.no_ai)))
            print("\nsource errors: cannot advise against plan", file=sys.stderr)
            return 1
        findings = ad_advisor.advise(adexport.load_export(a.ad_export), rows, today or dt.date.today())
        print(ad_advisor.brief(findings, LLMClient(enabled=not a.no_ai)), end="")
        return 0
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
