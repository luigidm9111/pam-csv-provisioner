import datetime as dt
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
import sys
from pathlib import Path
from unittest import mock

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from pam_csv_provisioner import ad_advisor, adexport, cli, sources, validate as V
from pam_csv_provisioner.adapters import (InMemoryAdapter, SafeguardRestAdapter, AdapterError,
                                          decode_meta, encode_meta)
from pam_csv_provisioner.explain import explain
from pam_csv_provisioner.llm import LLMClient
from pam_csv_provisioner.plan import AuditLog, apply_plan, build_plan, render_diff
from pam_csv_provisioner.schema import load_csv_text

EX = Path(__file__).resolve().parent.parent / "examples"
TODAY = dt.date(2026, 12, 17)


def codes(issues):
    return [i.code for i in issues]


class SchemaTests(unittest.TestCase):
    def test_missing_column(self):
        rows, iss = load_csv_text("account_name,asset_name\na,b\n")
        self.assertEqual(rows, [])
        self.assertEqual(codes(iss), ["SCHEMA_COLUMNS"])

    def test_bad_values(self):
        hdr = "account_name,asset_name,network_address,platform,role,access_policy,privileged,expires_on\n"
        rows, iss = load_csv_text(hdr + "abc,srv-1,1.1.1.1,linux,admin,approval,maybe,31-12-2026\n,x,y,z,w,v,true,\n")
        self.assertEqual(rows, [])
        self.assertEqual(set(codes(iss)), {"SCHEMA_BOOL", "SCHEMA_DATE", "SCHEMA_EMPTY"})


class ValidateTests(unittest.TestCase):
    def test_expected_anomalies(self):
        rows, iss = load_csv_text((EX / "sample_accounts.csv").read_text())
        self.assertEqual(iss, [])
        issues = V.validate(rows, V.load_rules(), TODAY)
        c = codes(issues)
        for expected in ("DUPLICATE", "NAMING", "PRIV_POLICY", "PRIV_NO_EXPIRY",
                         "PRIV_LONG_EXPIRY", "ASSET_CONFLICT", "GENERIC_ACCOUNT"):
            self.assertIn(expected, c)
        self.assertTrue(V.has_errors(issues))

    def test_clean_file(self):
        rows, _ = load_csv_text((EX / "clean_accounts.csv").read_text())
        self.assertEqual(V.validate(rows, V.load_rules(), TODAY), [])

    def test_custom_rules(self):
        rows, _ = load_csv_text((EX / "clean_accounts.csv").read_text())
        rules = V.load_rules()
        rules["allowed_roles"] = ["viewer"]
        self.assertIn("ROLE_UNKNOWN", codes(V.validate(rows, rules, TODAY)))


class PlanTests(unittest.TestCase):
    def rows(self):
        return load_csv_text((EX / "clean_accounts.csv").read_text())[0]

    def test_create_then_idempotent(self):
        ad = InMemoryAdapter()
        plan = build_plan(self.rows(), ad)
        self.assertEqual([a.op for a in plan], ["create_asset"] * 2 + ["create_account"] * 3)
        ok, err = apply_plan(plan, ad, AuditLog(), dry_run=False)
        self.assertEqual((ok, err), (5, None))
        self.assertEqual(build_plan(self.rows(), ad), [])  # second run: no-op
        self.assertIn("No changes", render_diff([]))

    def test_dry_run_does_not_touch(self):
        ad = InMemoryAdapter()
        audit = AuditLog()
        apply_plan(build_plan(self.rows(), ad), ad, audit, dry_run=True)
        self.assertEqual(ad.calls, [])
        self.assertTrue(all(e["status"] == "planned" for e in audit.entries))

    def test_update_diff_and_prune(self):
        ad = InMemoryAdapter()
        apply_plan(build_plan(self.rows(), ad), ad, AuditLog(), dry_run=False)
        ad.accounts[("srv-app-01", "alice.demo")]["role"] = "viewer"
        ad.accounts[("srv-app-01", "zed.demo")] = {"role": "viewer", "access_policy": "standard",
                                                     "privileged": False, "expires_on": ""}
        self.assertEqual([a.op for a in build_plan(self.rows(), ad)], ["update_account"])
        plan = build_plan(self.rows(), ad, prune=True)
        self.assertEqual([a.op for a in plan], ["update_account", "delete_account"])
        self.assertIn("role: 'viewer' -> 'operator'", render_diff(plan))

    def test_error_stops_and_is_audited(self):
        ad = InMemoryAdapter()
        plan = build_plan(self.rows(), ad)[2:]  # accounts without their assets
        audit = AuditLog()
        ok, err = apply_plan(plan, ad, audit, dry_run=False)
        self.assertEqual(ok, 0)
        self.assertIsInstance(err, AdapterError)
        self.assertEqual(audit.entries[-1]["status"], "error")

    def test_audit_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.jsonl"
            ad = InMemoryAdapter()
            apply_plan(build_plan(self.rows(), ad), ad, AuditLog(str(p)), dry_run=False)
            lines = [json.loads(x) for x in p.read_text().splitlines()]
            self.assertEqual(len(lines), 5)
            self.assertNotIn("password", p.read_text().lower())


class SafeguardAdapterTests(unittest.TestCase):
    def make(self, responses):
        calls = []

        def transport(method, url, headers, body):
            calls.append((method, url, headers, json.loads(body) if body else None))
            return responses.pop(0)
        return SafeguardRestAdapter("pam.example.invalid", "svc", "pw", transport=transport), calls

    def test_login_and_create(self):
        ad, calls = self.make([(200, {"access_token": "sts"}), (200, {"UserToken": "ut"}),
                               (200, {"Id": 7}), (200, {"Id": 9})])
        ad.create_asset("srv-1", {"network_address": "10.0.0.1", "platform": "linux"})
        ad.create_account("srv-1", "alice.demo", {"role": "admin", "privileged": True})
        self.assertEqual(calls[0][1], "https://pam.example.invalid/RSTS/oauth2/token")
        self.assertEqual(calls[0][3]["grant_type"], "password")
        self.assertEqual(calls[1][3], {"StsAccessToken": "sts"})
        self.assertEqual(calls[2][2]["Authorization"], "Bearer ut")
        self.assertEqual(calls[3][3]["Asset"], {"Id": 7})
        self.assertIn("privileged=true", calls[3][3]["Description"])

    def test_list_roundtrip(self):
        meta = encode_meta({"role": "admin", "access_policy": "approval", "privileged": True, "expires_on": "2027-01-01"})
        ad, _ = self.make([(200, {"access_token": "s"}), (200, {"UserToken": "u"}),
                           (200, [{"Id": 1, "Name": "alice", "AssetName": "srv-1", "Description": meta},
                                  {"Id": 2, "Name": "foreign", "AssetName": "srv-1", "Description": "other"}])])
        acc = ad.list_accounts()
        self.assertEqual(list(acc), [("srv-1", "alice")])  # unmanaged accounts are ignored
        self.assertIs(acc[("srv-1", "alice")]["privileged"], True)
        self.assertEqual(decode_meta("x"), {})

    def test_http_error(self):
        ad, _ = self.make([(401, None)])
        with self.assertRaises(AdapterError):
            ad.login()

    def test_filter_escaping(self):
        ad, calls = self.make([(200, {"access_token": "s"}), (200, {"UserToken": "u"}), (200, [{"Id": 3}])])
        ad._asset_id("o'brien")
        self.assertIn("Name eq 'o\\'brien'", calls[-1][1])


class ExplainAndCliTests(unittest.TestCase):
    def test_explain_fallback_and_ai(self):
        rows, _ = load_csv_text((EX / "sample_accounts.csv").read_text())
        iss = V.validate(rows, V.load_rules(), TODAY)
        self.assertIn("without an end date", explain(iss, LLMClient(key="", enabled=True)))
        resp = mock.MagicMock()
        resp.read.return_value = json.dumps({"choices": [{"message": {"content": "theme: privilege"}}]}).encode()
        resp.__enter__.return_value = resp
        with mock.patch("urllib.request.urlopen", return_value=resp):
            self.assertIn("theme: privilege", explain(iss, LLMClient(base="http://x.invalid", key="k")))

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict("os.environ", {}, clear=True), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_cli_flow(self):
        clean = str(EX / "clean_accounts.csv")
        self.assertEqual(self.run_cli("validate", str(EX / "sample_accounts.csv"), "--today", "2026-12-17", "--no-ai")[0], 1)
        with tempfile.TemporaryDirectory() as d:
            st, au = str(Path(d) / "s.json"), str(Path(d) / "a.jsonl")
            base = ["--today", "2026-12-17", "--no-ai", "--state", st, "--audit", au]
            self.assertEqual(self.run_cli("apply", clean, *base)[0], 0)  # no --yes => dry-run
            self.assertFalse(Path(st).exists())
            self.assertEqual(self.run_cli("apply", clean, "--yes", *base)[0], 0)
            self.assertTrue(Path(st).exists())
            self.assertIn("No changes", self.run_cli("plan", clean, *base)[1])


SRC = EX / "sources"


class SourceAdapterTests(unittest.TestCase):
    def test_csv_other_columns_json_mapping(self):
        rows, iss = sources.load_source(SRC / "hr_export.csv", "csv", sources.load_mapping(SRC / "hr_mapping.json"))
        self.assertEqual(iss, [])
        self.assertEqual(len(rows), 3)
        carol = [r for r in rows if r.account_name == "carol.demo"][0]
        self.assertEqual((carol.role, carol.platform, carol.privileged, carol.expires_on),
                         ("admin", "linux", True, "2027-02-10"))
        self.assertEqual(V.validate(rows, V.load_rules(), TODAY), [])

    def test_yaml_equals_json_mapping(self):
        self.assertEqual(sources.load_mapping(SRC / "hr_mapping.yaml"), sources.load_mapping(SRC / "hr_mapping.json"))

    def test_json_source(self):
        rows, iss = sources.load_source(SRC / "inventory.json", "auto", sources.load_mapping(SRC / "inventory_mapping.json"))
        self.assertEqual((iss, [r.account_name for r in rows]), ([], ["dave.demo", "frank.demo"]))
        self.assertTrue(rows[1].privileged)

    def test_json_bad_shape(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.json"; p.write_text('{"a": 1}')
            rows, iss = sources.load_source(p, "json", {})
            self.assertEqual((rows, codes(iss)), ([], ["SOURCE_JSON"]))

    def test_bad_value_still_flagged(self):
        recs = [{"account_name": "x.demo", "asset_name": "srv-1", "network_address": "1.1.1.1", "platform": "linux",
                 "role": "admin", "access_policy": "approval", "privileged": "perhaps"}]
        rows, iss = load_csv_text(sources.records_to_csv_text(sources.normalize_records(recs, {})))
        self.assertEqual((rows, codes(iss)), ([], ["SCHEMA_BOOL"]))

    def test_ldif_to_rows(self):
        m = sources.load_mapping(SRC / "ad_mapping.json")
        rows, iss = sources.load_source(SRC / "ad_export.ldif", "auto", m, TODAY)
        got = {(r.account_name, r.asset_name, r.role) for r in rows}
        self.assertEqual(got, {("alice.demo", "srv-app-01", "operator"), ("carol.demo", "srv-app-01", "admin"),
                               ("erin.demo", "srv-db-01", "auditor"), ("hugo.demo", "srv-app-01", "viewer")})
        self.assertEqual(codes(iss), ["SOURCE_DISABLED_USER"])
        carol = [r for r in rows if r.account_name == "carol.demo"][0]
        self.assertEqual((carol.privileged, carol.expires_on, carol.network_address),
                         (True, "2027-02-15", "10.0.0.11"))

    def test_ad_csv_to_rows(self):
        m = sources.load_mapping(SRC / "ad_mapping.json")
        rows, iss = sources.load_source(SRC / "ad_export.csv", "ad", m, TODAY)
        self.assertEqual(sorted(r.account_name for r in rows), ["alice.demo", "carol.demo", "erin.demo"])

    def test_cli_normalize_and_plan_from_mapped_source(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(["normalize", str(SRC / "hr_export.csv"), "--mapping", str(SRC / "hr_mapping.yaml")])
        self.assertEqual(rc, 0)
        self.assertTrue(out.getvalue().startswith("account_name,asset_name,"))
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            rc = cli.main(["plan", str(SRC / "hr_export.csv"), "--mapping", str(SRC / "hr_mapping.json"),
                           "--today", "2026-12-17", "--no-ai"])
        self.assertEqual(rc, 0)
        self.assertIn("+ create_account srv-app-01/carol.demo", out.getvalue())


class AdAdvisorTests(unittest.TestCase):
    def setUp(self):
        self.exp = adexport.load_export(SRC / "ad_export.ldif")
        self.rows, _ = load_csv_text((EX / "clean_accounts.csv").read_text())

    def test_ldif_parse(self):
        self.assertEqual(len(self.exp.users), 5)
        self.assertEqual(self.exp.groups["PAM-srv-web-01-viewer"], [])
        self.assertFalse([u for u in self.exp.users if u.sam == "gina.demo"][0].enabled)

    def test_findings(self):
        f = ad_advisor.advise(self.exp, self.rows, TODAY)
        got = {(x.code, x.subject) for x in f}
        self.assertIn(("EMPTY_GROUP", "PAM-srv-web-01-viewer"), got)
        self.assertIn(("ORPHAN_ACCOUNT", "gina.demo"), got)
        self.assertIn(("EXCESS_PRIVILEGE", "carol.demo"), got)
        self.assertIn(("STALE_ACCOUNT", "hugo.demo"), got)
        self.assertIn(("PLAN_MISMATCH", "hugo.demo@srv-app-01"), got)
        self.assertEqual(f[0].severity, "high")

    def test_plan_account_missing_in_directory(self):
        rows, _ = load_csv_text((EX / "clean_accounts.csv").read_text() + "zed.demo,srv-db-01,10.0.0.21,linux,viewer,standard,false,\n")
        got = {(x.code, x.subject) for x in ad_advisor.advise(self.exp, rows, TODAY)}
        self.assertIn(("ORPHAN_ACCOUNT", "zed.demo"), got)

    def test_no_findings_on_consistent_data(self):
        exp = adexport.from_csv("sAMAccountName,enabled,lastLogon,memberOf\nerin.demo,true,2026-12-01,CN=PAM-srv-db-01-auditor\n")
        rows, _ = load_csv_text("account_name,asset_name,network_address,platform,role,access_policy,privileged\n"
                                "erin.demo,srv-db-01,10.0.0.21,linux,auditor,standard,false\n")
        self.assertEqual(ad_advisor.advise(exp, rows, TODAY), [])

    def test_no_ai_fallback_and_llm_failure(self):
        f = ad_advisor.advise(self.exp, self.rows, TODAY)
        base = ad_advisor.render(f)
        self.assertEqual(ad_advisor.brief(f, LLMClient(key="", enabled=True)), base)
        class Boom(LLMClient):
            def chat(self, s, u): raise OSError("net down")
        out = ad_advisor.brief(f, Boom(key="k"))
        self.assertTrue(out.startswith(base))
        self.assertIn("AI layer unavailable", out)

    def test_ai_brief_used_when_enabled(self):
        f = ad_advisor.advise(self.exp, self.rows, TODAY)
        c = LLMClient(key="k")
        with mock.patch.object(LLMClient, "chat", return_value="- fix gina.demo"):
            self.assertIn("AI brief:\n- fix gina.demo", ad_advisor.brief(f, c))

    def test_cli_advise_no_ai(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["advise", str(EX / "clean_accounts.csv"), "--ad-export", str(SRC / "ad_export.ldif"),
                           "--today", "2026-12-17", "--no-ai"])
        self.assertEqual(rc, 0)
        self.assertIn("ORPHAN_ACCOUNT", out.getvalue())
        self.assertNotIn("AI brief", out.getvalue())

    def test_cli_advise_directory_only_and_excess_pam_groups(self):
        exp = adexport.from_csv(
            "sAMAccountName,enabled,lastLogon,memberOf\n"
            "dave.demo,true,2026-12-10,"
            "CN=PAM-srv-1-viewer;CN=PAM-srv-2-viewer;CN=PAM-srv-3-viewer;CN=PAM-srv-4-viewer\n"
        )
        got = {(x.code, x.subject) for x in ad_advisor.advise(exp, None, TODAY)}
        self.assertIn(("EXCESS_PRIVILEGE", "dave.demo"), got)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["advise", "--ad-export", str(SRC / "ad_export.ldif"),
                           "--today", "2026-12-17", "--no-ai"])
        self.assertEqual(rc, 0)
        self.assertIn("EMPTY_GROUP", out.getvalue())
        self.assertNotIn("PLAN_MISMATCH", out.getvalue())


if __name__ == "__main__":
    unittest.main()
