# pam-csv-provisioner

![python](https://img.shields.io/badge/python-3.9%2B-blue) ![deps](https://img.shields.io/badge/dependencies-stdlib%20only-green) ![tests](https://img.shields.io/badge/tests-16%20passing-brightgreen) ![license](https://img.shields.io/badge/license-MIT-lightgrey)

**Lingua / Language:** [Italiano](#italiano) · [English](#english)

> Non affiliato ne' approvato da One Identity o da altri vendor citati; i marchi appartengono ai rispettivi titolari. / Not affiliated with or endorsed by One Identity or any vendor mentioned; trademarks belong to their owners.

---

# Italiano

## Indice
1. [Problema risolto](#problema-risolto) · 2. [A chi serve](#a-chi-serve) · 3. [Architettura](#architettura) · 4. [Installazione](#installazione) · 5. [Uso](#uso) · 6. [Formato input](#formato-input) · 7. [Output di esempio](#output-di-esempio) · 8. [Estendere con un nuovo adapter](#estendere-con-un-nuovo-adapter) · 9. [Sicurezza, dry-run, idempotenza, audit](#sicurezza-dry-run-idempotenza-audit) · 10. [Cosa dimostra](#cosa-dimostra) · 11. [Struttura repo](#struttura-repo) · 12. [Documentazione pubblica](#documentazione-pubblica) · 13. [Licenza](#licenza)

## Problema risolto
Caricare in blocco account e asset in una piattaforma PAM da un CSV e' veloce ma rischioso: duplicati, nomi fuori standard, privilegi senza scadenza o senza approvazione, asset ambigui. `pam-csv-provisioner` **valida** il CSV con regole configurabili, costruisce un **piano con diff** (dry-run di default), lo applica solo con `--yes` tramite un **adapter** e scrive un **audit log JSONL** senza segreti. Rieseguire lo stesso CSV produce zero azioni (idempotenza).

## A chi serve
Team IAM/PAM e operations che gestiscono onboarding massivo di account privilegiati e vogliono controlli ripetibili e tracciabili prima di toccare la piattaforma.

## Architettura
```mermaid
flowchart LR
    CSV[CSV] --> V[validate: schema, duplicati, naming, regole privilegio]
    V -->|errori| STOP[stop: nessun piano]
    V --> P[plan + diff vs stato corrente]
    P -->|default| DR[dry-run]
    P -->|apply --yes| AD[(PamAdapter)]
    AD --> M[InMemoryAdapter]
    AD --> S[SafeguardRestAdapter]
    AD --> AU[(audit JSONL)]
    V -.-> AI[LLM opzionale: spiega le anomalie]
```

## Installazione
Solo libreria standard Python (>= 3.9), nessun virtualenv:
```bash
git clone <url-del-repo> pam-csv-provisioner && cd pam-csv-provisioner
export PYTHONPATH=src
```

## Uso
```bash
python3 -m pam_csv_provisioner validate examples/sample_accounts.csv --no-ai
python3 -m pam_csv_provisioner plan  examples/clean_accounts.csv --state /tmp/state.json --no-ai
python3 -m pam_csv_provisioner apply examples/clean_accounts.csv --state /tmp/state.json --audit /tmp/audit.jsonl --yes --no-ai
python3 -m pam_csv_provisioner plan  examples/clean_accounts.csv --state /tmp/state.json --no-ai   # "No changes"
```
Opzioni: `--rules` (regole personalizzate), `--adapter memory|safeguard`, `--state`, `--prune` (elimina anche gli account gestiti assenti dal CSV), `--audit`, `--yes`, `--no-ai`, `--today YYYY-MM-DD`. Exit code: 0 ok, 1 validazione fallita, 3 errore in applicazione.

Adapter REST d'esempio: `--adapter safeguard` con le variabili d'ambiente `SAFEGUARD_HOST`, `SAFEGUARD_USER`, `SAFEGUARD_PASSWORD`, `SAFEGUARD_CA_FILE`. Layer AI: `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL`.

### Screenshot (output reale dei comandi)
Validazione di un CSV con anomalie:

![validate](docs/img/01-validate.png)

Piano in dry-run:

![plan](docs/img/02-dry-run-plan.png)

Apply, secondo plan idempotente e audit log:

![apply](docs/img/03-apply-idempotent.png)

Test:

![tests](docs/img/04-tests.png)

## Formato input
CSV con intestazione, dati d'esempio inventati:
```csv
account_name,asset_name,network_address,platform,role,access_policy,privileged,expires_on
alice.demo,srv-app-01,10.0.0.11,linux,operator,standard,false,
carol.demo,srv-app-01,10.0.0.11,linux,admin,approval,true,2027-02-10
```
Regole in `src/pam_csv_provisioner/data/default_rules.json`: pattern dei nomi, ruoli e policy ammessi, ruoli privilegiati, policy obbligatorie per i privilegiati, scadenza obbligatoria e massima (90 giorni), nomi generici, massimo account per asset, divieto di wildcard.

## Output di esempio
```text
+ create_asset srv-app-01
      network_address: None -> '10.0.0.11'
      platform: None -> 'linux'
+ create_account srv-app-01/carol.demo
      access_policy: None -> 'approval'
      expires_on: None -> '2027-02-10'
planned 5 action(s)
```
Secondo `plan` dopo `apply`: `No changes: desired state already in place.` Riga di audit:
```json
{"ts": "2026-12-18T18:31:17+00:00", "op": "create_account", "target": "srv-app-01/carol.demo", "status": "ok", "dry_run": false, "detail": ""}
```

## Estendere con un nuovo adapter
Implementare l'interfaccia `PamAdapter` (`adapters.py`) e aggiungerla alla scelta `--adapter` in `cli.py`:
```python
from pam_csv_provisioner.adapters import PamAdapter

class MyPamAdapter(PamAdapter):
    def list_assets(self): ...                      # {nome: {attributi}}
    def list_accounts(self): ...                    # {"asset/account": {attributi}}
    def create_asset(self, name, attrs): ...
    def update_asset(self, name, attrs): ...
    def create_account(self, asset, account, attrs): ...
    def update_account(self, asset, account, attrs): ...
    def delete_account(self, asset, account): ...
```
Piano e diff sono calcolati sul risultato di `list_*`; validazione e audit non cambiano.

## Sicurezza, dry-run, idempotenza, audit
* **Dry-run di default**: `plan` e `apply` senza `--yes` non modificano nulla.
* **Nessun piano se la validazione fallisce.**
* **Idempotenza**: il piano e' la differenza tra stato desiderato e stato letto; stato uguale = 0 azioni.
* **Audit JSONL** per ogni operazione (timestamp, op, target, esito, flag dry_run), senza password o token.
* Credenziali solo da variabili d'ambiente; verifica TLS attiva, CA personalizzabile con `SAFEGUARD_CA_FILE`.
* `--prune` e' esplicito: senza, nulla viene eliminato.
* L'AI (opzionale) spiega le anomalie, non modifica ne' approva nulla.

## Cosa dimostra
Validazione a regole configurabili, piano/diff e dry-run, idempotenza, separazione adapter/logica, audit senza segreti, client REST con trasporto iniettabile e test senza rete.

## Struttura repo
```text
src/pam_csv_provisioner/  cli.py  schema.py  validate.py  plan.py  adapters.py
                          explain.py  llm.py  data/default_rules.json
examples/  sample_accounts.csv (con anomalie)  clean_accounts.csv
docs/  architecture.md  img/*.png
tests/test_all.py
```
Test: `/usr/bin/python3 -I -m unittest -v`

## Documentazione pubblica
L'adapter REST d'esempio si basa sulle API REST pubbliche del prodotto, documentate qui:
* API access (rSTS token + `Token/LoginResponse`): https://docs.oneidentity.com/bundle/safeguard-for-privileged-passwords_administration-guide_8.2/page/guides/administrationguide/faq-accessingtheapi.htm
* Query parameters (`filter`, `fields`): https://support.oneidentity.com/technical-documents/one-identity-safeguard-for-privileged-passwords/7.5/administration-guide/4
* Swagger dell'appliance: `https://<appliance>/service/core/swagger/`
* SDK ufficiale: https://github.com/OneIdentity/SafeguardDotNet

## Licenza
MIT (vedi `LICENSE`). Progetto personale di portfolio, reimplementazione generica scritta da zero da documentazione pubblica. Non affiliato ne' approvato dai vendor citati.

---

# English

## Table of contents
1. [Problem solved](#problem-solved) · 2. [Who is it for](#who-is-it-for) · 3. [Architecture](#architecture-1) · 4. [Installation](#installation) · 5. [Usage](#usage) · 6. [Input format](#input-format) · 7. [Sample output](#sample-output) · 8. [Adding a new adapter](#adding-a-new-adapter) · 9. [Safety, dry-run, idempotency, audit](#safety-dry-run-idempotency-audit) · 10. [What it demonstrates](#what-it-demonstrates) · 11. [Repo layout](#repo-layout) · 12. [Public documentation](#public-documentation) · 13. [License](#license)

## Problem solved
Bulk-loading accounts and assets into a PAM platform from a CSV is fast but risky: duplicates, off-standard names, privileges without expiry or approval, ambiguous assets. `pam-csv-provisioner` **validates** the CSV against configurable rules, builds a **diff plan** (dry-run by default), applies it only with `--yes` through an **adapter**, and writes a secret-free **JSONL audit log**. Re-running the same CSV yields zero actions (idempotency).

## Who is it for
IAM/PAM and operations teams running bulk onboarding of privileged accounts who want repeatable, traceable checks before touching the platform.

## Architecture
```mermaid
flowchart LR
    CSV[CSV] --> V[validate: schema, duplicates, naming, privilege rules]
    V -->|errors| STOP[stop: no plan]
    V --> P[plan + diff vs current state]
    P -->|default| DR[dry-run]
    P -->|apply --yes| AD[(PamAdapter)]
    AD --> M[InMemoryAdapter]
    AD --> S[SafeguardRestAdapter]
    AD --> AU[(audit JSONL)]
    V -.-> AI[optional LLM explains anomalies]
```

## Installation
Python standard library only (>= 3.9), no virtualenv:
```bash
git clone <repo-url> pam-csv-provisioner && cd pam-csv-provisioner
export PYTHONPATH=src
```

## Usage
```bash
python3 -m pam_csv_provisioner validate examples/sample_accounts.csv --no-ai
python3 -m pam_csv_provisioner plan  examples/clean_accounts.csv --state /tmp/state.json --no-ai
python3 -m pam_csv_provisioner apply examples/clean_accounts.csv --state /tmp/state.json --audit /tmp/audit.jsonl --yes --no-ai
python3 -m pam_csv_provisioner plan  examples/clean_accounts.csv --state /tmp/state.json --no-ai   # "No changes"
```
Options: `--rules`, `--adapter memory|safeguard`, `--state`, `--prune` (also delete managed accounts absent from the CSV), `--audit`, `--yes`, `--no-ai`, `--today YYYY-MM-DD`. Exit codes: 0 ok, 1 validation failed, 3 apply error.

Example REST adapter: `--adapter safeguard` with env vars `SAFEGUARD_HOST`, `SAFEGUARD_USER`, `SAFEGUARD_PASSWORD`, `SAFEGUARD_CA_FILE`. AI layer: `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL`.

Screenshots of the real command output (same images as in the Italian section): `docs/img/01-validate.png`, `02-dry-run-plan.png`, `03-apply-idempotent.png`, `04-tests.png`.

![apply](docs/img/03-apply-idempotent.png)

## Input format
CSV with header; invented sample data:
```csv
account_name,asset_name,network_address,platform,role,access_policy,privileged,expires_on
alice.demo,srv-app-01,10.0.0.11,linux,operator,standard,false,
carol.demo,srv-app-01,10.0.0.11,linux,admin,approval,true,2027-02-10
```
Rules live in `src/pam_csv_provisioner/data/default_rules.json`: name patterns, allowed roles/policies, privileged roles, required policies and expiry for privileged grants (max 90 days), generic names, max accounts per asset, wildcard ban.

## Sample output
```text
+ create_asset srv-app-01
      network_address: None -> '10.0.0.11'
+ create_account srv-app-01/carol.demo
      access_policy: None -> 'approval'
planned 5 action(s)
```
Second `plan` after `apply`: `No changes: desired state already in place.`

## Adding a new adapter
Implement the `PamAdapter` interface (`adapters.py`: `list_assets`, `list_accounts`, `create_asset`, `update_asset`, `create_account`, `update_account`, `delete_account`) and add it to the `--adapter` choices in `cli.py`. Plan and diff are computed from `list_*`; validation and audit are unchanged (skeleton in the Italian section).

## Safety, dry-run, idempotency, audit
* **Dry-run by default**: `plan`, and `apply` without `--yes`, change nothing.
* **No plan when validation fails.**
* **Idempotency**: the plan is the difference between desired and read state; equal state = 0 actions.
* **JSONL audit** for every operation (timestamp, op, target, status, dry_run flag), never passwords or tokens.
* Credentials from environment variables only; TLS verification on, custom CA via `SAFEGUARD_CA_FILE`.
* `--prune` is explicit: without it nothing is deleted.
* The optional AI explains anomalies; it never modifies or approves anything.

## What it demonstrates
Configurable rule-based validation, diff/dry-run planning, idempotency, adapter/logic separation, secret-free audit, a REST client with injectable transport, network-free tests.

## Repo layout
See the tree in the Italian section. Tests: `/usr/bin/python3 -I -m unittest -v`.

## Public documentation
The example REST adapter is based on the product's public REST APIs (URLs in the Italian section: API access guide, query parameters, appliance Swagger, official SafeguardDotNet SDK).

## License
MIT (see `LICENSE`). Personal portfolio project, a generic reimplementation written from scratch from public documentation. Not affiliated with or endorsed by the vendors mentioned.
