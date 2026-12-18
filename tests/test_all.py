import datetime as dt
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest import mock

from pam_csv_provisioner import cli, validate as V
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


if __name__ == "__main__":
    unittest.main()
