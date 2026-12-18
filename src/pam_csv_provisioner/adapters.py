"""Adapter interface + in-memory adapter + example REST adapter for a PAM appliance.

The REST adapter follows the publicly documented One Identity Safeguard for Privileged
Passwords API flow (see README for URLs). Resource/field names for Assets and
AssetAccounts must be checked against the appliance's own Swagger UI
(https://<appliance>/service/core/swagger/) before real use.
"""
import json
import os
import ssl
import urllib.request
import urllib.error

MARK = "managed-by=pam-csv-provisioner"


class AdapterError(RuntimeError):
    pass


class PamAdapter:
    """Abstract interface. Keys: asset -> name, account -> (asset, account)."""

    def list_assets(self): raise NotImplementedError
    def list_accounts(self): raise NotImplementedError
    def create_asset(self, name, attrs): raise NotImplementedError
    def update_asset(self, name, attrs): raise NotImplementedError
    def create_account(self, asset, account, attrs): raise NotImplementedError
    def update_account(self, asset, account, attrs): raise NotImplementedError
    def delete_account(self, asset, account): raise NotImplementedError


class InMemoryAdapter(PamAdapter):
    def __init__(self, assets=None, accounts=None):
        self.assets = dict(assets or {})
        self.accounts = dict(accounts or {})
        self.calls = []

    def list_assets(self): return {k: dict(v) for k, v in self.assets.items()}
    def list_accounts(self): return {k: dict(v) for k, v in self.accounts.items()}

    def create_asset(self, name, attrs):
        self.calls.append(("create_asset", name)); self.assets[name] = dict(attrs)

    def update_asset(self, name, attrs):
        self.calls.append(("update_asset", name)); self.assets[name].update(attrs)

    def create_account(self, asset, account, attrs):
        if asset not in self.assets:
            raise AdapterError("unknown asset " + asset)
        self.calls.append(("create_account", asset, account)); self.accounts[(asset, account)] = dict(attrs)

    def update_account(self, asset, account, attrs):
        self.calls.append(("update_account", asset, account)); self.accounts[(asset, account)].update(attrs)

    def delete_account(self, asset, account):
        self.calls.append(("delete_account", asset, account)); del self.accounts[(asset, account)]

    def dump(self):
        return json.dumps({"assets": self.assets,
                           "accounts": {"%s/%s" % k: v for k, v in self.accounts.items()}}, indent=1, sort_keys=True)

    @classmethod
    def load(cls, text):
        d = json.loads(text)
        return cls(d.get("assets", {}), {tuple(k.split("/", 1)): v for k, v in d.get("accounts", {}).items()})


def encode_meta(attrs):
    parts = [MARK] + ["%s=%s" % (k, str(v).lower() if isinstance(v, bool) else v) for k, v in sorted(attrs.items())]
    return ";".join(parts)


def decode_meta(desc):
    out = {}
    if not desc or MARK not in desc:
        return out
    for p in desc.split(";"):
        if "=" in p and p != MARK:
            k, v = p.split("=", 1)
            out[k] = (v == "true") if v in ("true", "false") else v
    return out


def _q(s):
    return s.replace("\\", "\\\\").replace("'", "\\'")


class SafeguardRestAdapter(PamAdapter):
    """Illustrative REST adapter. Role/policy/expiry metadata is kept in the Description
    field as a marker string; mapping to the product's native entitlement/policy objects is
    deliberately left as an extension point."""

    def __init__(self, host, user=None, password=None, scope="rsts:sts:primaryproviderid:local",
                 ca_file=None, verify_tls=True, transport=None):
        self.base = "https://" + host.rstrip("/")
        self.user = user or os.environ.get("SAFEGUARD_USER", "")
        self.password = password or os.environ.get("SAFEGUARD_PASSWORD", "")
        self.scope = scope
        self.token = None
        self.transport = transport or self._urllib_transport
        self._ctx = ssl.create_default_context(cafile=ca_file)
        if not verify_tls:
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE
        self._asset_ids, self._account_ids = {}, {}

    @classmethod
    def from_env(cls):
        return cls(os.environ["SAFEGUARD_HOST"], ca_file=os.environ.get("SAFEGUARD_CA_FILE"))

    def _urllib_transport(self, method, url, headers, body):
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, context=self._ctx, timeout=30) as r:
                raw = r.read().decode()
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            return e.code, None

    def _call(self, method, path, body=None, auth=True):
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if auth:
            if not self.token:
                self.login()
            headers["Authorization"] = "Bearer " + self.token
        data = json.dumps(body).encode() if body is not None else None
        status, payload = self.transport(method, self.base + path, headers, data)
        if status >= 300:
            raise AdapterError("%s %s -> HTTP %s" % (method, path, status))
        return payload

    def login(self):
        """Two-step flow from the public docs: rSTS token, then exchange for a user token."""
        sts = self._call("POST", "/RSTS/oauth2/token", {
            "grant_type": "password", "username": self.user,
            "password": self.password, "scope": self.scope}, auth=False)
        res = self._call("POST", "/service/core/v4/Token/LoginResponse",
                         {"StsAccessToken": sts["access_token"]}, auth=False)
        self.token = res["UserToken"]

    def list_assets(self):
        out = {}
        for a in self._call("GET", "/service/core/v4/Assets?fields=Id,Name,NetworkAddress,Description") or []:
            meta = decode_meta(a.get("Description"))
            out[a["Name"]] = {"network_address": a.get("NetworkAddress"), "platform": meta.get("platform")}
            self._asset_ids[a["Name"]] = a["Id"]
        return out

    def list_accounts(self):
        out = {}
        for a in self._call("GET", "/service/core/v4/AssetAccounts?fields=Id,Name,AssetName,Description") or []:
            meta = decode_meta(a.get("Description"))
            if meta:
                key = (a["AssetName"], a["Name"])
                out[key] = {"role": meta.get("role"), "access_policy": meta.get("access_policy"),
                            "privileged": meta.get("privileged", False), "expires_on": meta.get("expires_on", "")}
                self._account_ids[key] = a["Id"]
        return out

    def _asset_id(self, name):
        if name not in self._asset_ids:
            r = self._call("GET", "/service/core/v4/Assets?filter=Name eq '%s'&fields=Id,Name" % _q(name))
            if not r:
                raise AdapterError("asset not found: " + name)
            self._asset_ids[name] = r[0]["Id"]
        return self._asset_ids[name]

    def create_asset(self, name, attrs):
        r = self._call("POST", "/service/core/v4/Assets", {
            "Name": name, "NetworkAddress": attrs["network_address"],
            "Description": encode_meta({"platform": attrs["platform"]})})
        self._asset_ids[name] = r["Id"]

    def update_asset(self, name, attrs):
        self._call("PUT", "/service/core/v4/Assets/%s" % self._asset_id(name), {
            "Name": name, "NetworkAddress": attrs["network_address"],
            "Description": encode_meta({"platform": attrs["platform"]})})

    def create_account(self, asset, account, attrs):
        self._call("POST", "/service/core/v4/AssetAccounts", {
            "Name": account, "Asset": {"Id": self._asset_id(asset)}, "Description": encode_meta(attrs)})

    def update_account(self, asset, account, attrs):
        aid = self._account_ids.get((asset, account))
        if aid is None:
            r = self._call("GET", "/service/core/v4/AssetAccounts?filter=Name eq '%s' and AssetName eq '%s'&fields=Id"
                           % (_q(account), _q(asset)))
            aid = r[0]["Id"]
        self._call("PUT", "/service/core/v4/AssetAccounts/%s" % aid, {
            "Name": account, "Asset": {"Id": self._asset_id(asset)}, "Description": encode_meta(attrs)})

    def delete_account(self, asset, account):
        self._call("DELETE", "/service/core/v4/AssetAccounts/%s" % self._account_ids[(asset, account)])
