# pam-csv-provisioner

![python](https://img.shields.io/badge/python-3.9%2B-blue) ![deps](https://img.shields.io/badge/dependencies-stdlib%20only-green) ![tests](https://img.shields.io/badge/tests-32%20passing-brightgreen) ![license](https://img.shields.io/badge/license-MIT-lightgrey)

**Lingua / Language:** [Italiano](#italiano) · [English](#english)

> Non affiliato ne' approvato da One Identity o da altri vendor citati; i marchi appartengono ai rispettivi titolari. / Not affiliated with or endorsed by One Identity or any vendor mentioned; trademarks belong to their owners.

---

# Italiano

## Indice
1. [Problema risolto](#problema-risolto) · 2. [A chi serve](#a-chi-serve) · 3. [Architettura](#architettura) · 4. [Installazione](#installazione) · 5. [Uso](#uso) · 6. [Source adapter multi-formato](#source-adapter-multi-formato) · 7. [Advisor Active Directory (sola lettura)](#advisor-active-directory-sola-lettura) · 8. [Output ed esempi](#output-ed-esempi) · 9. [Estendere con un nuovo adapter](#estendere-con-un-nuovo-adapter) · 10. [Sicurezza, dry-run, idempotenza, audit](#sicurezza-dry-run-idempotenza-audit) · 11. [Struttura repo](#struttura-repo) · 12. [Documentazione pubblica](#documentazione-pubblica) · 13. [Contatti](#contatti) · 14. [Licenza](#licenza)

## Problema risolto
Negli ambienti PAM reali le richieste di accesso arrivano da **fonti eterogenee e disordinate** (export HR con colonne arbitrarie, inventari JSON, export LDIF/CSV di Active Directory): inserirle a mano su **One Identity Safeguard** e' lento e soggetto a errori (duplicati, nomi fuori standard, privilegi senza scadenza o approvazione, target ambigui).

`pam-csv-provisioner` nasce per **provisionare automaticamente gli entitlement su One Identity Safeguard** seguendo una pipeline deterministica:

**fonti eterogenee -> modello strutturato -> validazione -> piano/diff -> entitlement provisionati (con audit)**

1. **Normalizzazione (`sources.py`)**: i *source adapter* trasformano CSV con colonne diverse (via mapping JSON/YAML), JSON ed export AD (LDIF/CSV gia' derivati) in uno schema canonico unico.
2. **Validazione (`validate.py`)**: blocca duplicati, conflitti di asset, nomi non conformi, privilegi senza scadenza o senza policy di approvazione.
3. **Provisioning automatico (`plan.py` + `SafeguardRestAdapter`)**: calcola il diff rispetto allo stato corrente (dry-run di default), applica le modifiche solo con `--yes` in modo idempotente e registra ogni azione in un audit log JSONL senza segreti.
4. **Preview UX conversazionale (`ad_advisor.py`, `explain.py`)**: le schermate in stile chat AI sono una **preview UX statica** costruita sopra gli **output reali dei comandi CLI one-shot** (`ad_advisor.py`, `explain.py`) — **non** è una web app chat integrata. Permette di visualizzare come un operatore potrebbe interrogare in sola lettura un export AD (LDIF/CSV) e rivedere normalizzazione, validazione e piano/diff prima di approvare `apply --yes`. Il provisioning resta deterministico e ripetibile; il layer AI opzionale è disattivabile con `--no-ai` e ripiega sempre sulle regole.

## A chi serve
Team IAM/PAM e operations che gestiscono onboarding e allineamento massivo di asset ed entitlement privilegiati su One Identity Safeguard e vogliono un flusso automatico, ripetibile e verificabile prima e dopo l'applicazione.

## Architettura
```mermaid
flowchart LR
    subgraph Fonti["Fonti eterogenee"]
        CSV["CSV colonne varie"]
        JSON["JSON inventario"]
        ADEXP["Export AD (LDIF / CSV)"]
    end
    MAP[("Mapping JSON/YAML")] --> NORM["Normalizzazione<br/>(sources.py)"]
    Fonti --> NORM
    NORM --> VAL["Validazione<br/>(schema + regole)"]
    VAL -->|errori| STOP["Stop: nessun piano"]
    VAL --> PLAN["Piano / Diff<br/>vs stato corrente"]
    PLAN -->|default| DR["Dry-run"]
    PLAN -->|"apply --yes"| AD[("PamAdapter")]
    AD --> MEM["InMemoryAdapter"]
    AD --> SG["SafeguardRestAdapter<br/>(One Identity Safeguard)"]
    AD --> AU[("Audit JSONL")]
    ADEXP -.->|sola lettura| ADV["ad_advisor.py<br/>orfani, gruppi vuoti,<br/>privilegi, mismatch"]
    VAL -.-> ADV
    VAL -.-> AI["Agente AI opzionale<br/>(--no-ai: solo regole)"]
    ADV -.-> AI
```

## Installazione
Solo libreria standard Python (>= 3.9), nessuna dipendenza esterna, nessun virtualenv:
```bash
git clone https://github.com/luigidm9111/pam-csv-provisioner pam-csv-provisioner && cd pam-csv-provisioner
export PYTHONPATH=src
```

## Uso
```bash
# Validazione CSV canonico
python3 -m pam_csv_provisioner validate examples/sample_accounts.csv --no-ai

# Normalizzazione da fonti eterogenee verso CSV canonico
python3 -m pam_csv_provisioner normalize examples/sources/hr_export.csv --mapping examples/sources/hr_mapping.yaml

# Piano in dry-run (da CSV, JSON o export AD)
python3 -m pam_csv_provisioner plan examples/clean_accounts.csv --state /tmp/state.json --no-ai
python3 -m pam_csv_provisioner plan examples/sources/inventory.json --mapping examples/sources/inventory_mapping.json --no-ai

# Apply su adapter (solo con --yes) e verifica idempotenza
python3 -m pam_csv_provisioner apply examples/clean_accounts.csv --state /tmp/state.json --audit /tmp/audit.jsonl --yes --no-ai
python3 -m pam_csv_provisioner plan  examples/clean_accounts.csv --state /tmp/state.json --no-ai   # "No changes"

# Advisor AD in sola lettura su export LDIF/CSV sintetico confrontato col piano (data fissata per riproducibilità)
python3 -m pam_csv_provisioner advise examples/clean_accounts.csv --ad-export examples/sources/ad_export.ldif --today 2026-12-20 --no-ai
```
Opzioni principali: `--source-format auto|csv|json|ad`, `--mapping` (JSON/YAML), `--ad-export` (LDIF/CSV), `--rules`, `--adapter memory|safeguard`, `--state`, `--prune` (elimina anche gli account gestiti assenti dalla sorgente), `--audit`, `--yes`, `--no-ai`, `--today YYYY-MM-DD`. Exit code: `0` ok, `1` validazione fallita, `2` argomenti incompleti, `3` errore in applicazione.

Adapter REST per One Identity Safeguard: `--adapter safeguard` con variabili d'ambiente `SAFEGUARD_HOST`, `SAFEGUARD_USER`, `SAFEGUARD_PASSWORD`, `SAFEGUARD_CA_FILE`. Layer AI opzionale: `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL`.

## Source adapter multi-formato
Il modulo `sources.py` converte tutte le sorgenti nello schema interno (`account_name, asset_name, network_address, platform, role, access_policy, privileged, expires_on`) prima di eseguire gli stessi controlli di schema e validazione:
* **CSV con colonne arbitrarie** + mapping **JSON o YAML** (`columns`, `defaults`, `value_map`, `lowercase`, `date_format`, `privileged_roles`).
* **JSON** (lista di oggetti o `{"records": [...]}` con mapping configurabile).
* **Export AD (LDIF / CSV)** tramite `adexport.py`: parser generico di sola lettura su file export gia' derivati; mappa i gruppi che rispettano `group_pattern` (es. `PAM-<asset>-<role>`) in entitlement e salta gli account disabilitati segnalandoli con warning.

Esempi con dati sintetici in `examples/sources/`: `hr_export.csv` (`hr_mapping.json`, `hr_mapping.yaml`), `inventory.json` (`inventory_mapping.json`), `ad_export.ldif`, `ad_export.csv`, `ad_mapping.json`.

## Advisor Active Directory (sola lettura)
Il modulo `ad_advisor.py` analizza in **sola lettura** un export LDIF o CSV gia' estratto dalla directory (senza collegarsi a un AD reale) e produce indicazioni e alert ordinati per severita':
* `ORPHAN_ACCOUNT`: account disabilitati in directory ancora membri di gruppi privilegiati/PAM, oppure account presenti nel piano ma assenti nell'export.
* `EMPTY_GROUP`: gruppi presenti nell'export LDIF privi di membri.
* `EXCESS_PRIVILEGE`: appartenenza a gruppi privilegiati predefiniti (es. `Domain Admins`) o superamento della soglia di gruppi PAM (`max_pam_groups`).
* `STALE_ACCOUNT`: account abilitati con `lastLogon` oltre soglia (`stale_days`) ancora assegnati a gruppi.
* `PLAN_MISMATCH`: divergenze tra entitlement previsti dal piano e appartenenze ai gruppi nell'export AD.

Le regole deterministiche vengono sempre eseguite; se `LLM_API_KEY` e' configurata e non si passa `--no-ai`, l'agente AI sintetizza i finding in un breve riepilogo operativo senza mai modificare directory o piano. Con `--no-ai` o in caso di errore di rete/API resta attivo il fallback deterministico.

## Output ed esempi
### Interfaccia chat AI (anteprima UI con output reale del motore, dati sintetici)
> Le due schermate seguenti sono una **preview UX statica** costruita sopra gli **output reali** dei comandi CLI one-shot `advise`, `normalize` e `plan` eseguiti sui dati sintetici del repository (non una web app chat integrata; nessuna connessione a Active Directory o One Identity Safeguard reali). **Nota riproducibilità date:** `01-ai-chat-ad-advisor.png` usa `--today 2026-12-20` (`hugo.demo`: `309` giorni senza logon), mentre lo screenshot CLI `06-ad-advisor.png` è stato catturato con `--today 2026-12-17` (`306` giorni).

**Audit Active Directory in linguaggio naturale** (`ad_advisor` in sola lettura su `ad_export.ldif` confrontato con `clean_accounts.csv`):

![ai-chat-ad-advisor](docs/img/01-ai-chat-ad-advisor.png)

**Normalizzazione multi-formato e piano dry-run Safeguard** (`hr_export.csv`, `inventory.json`, `ad_export.ldif` -> diff idempotente con approvazione prima di `apply --yes`):

![ai-chat-provisioning-plan](docs/img/02-ai-chat-provisioning-plan.png)

### Dettagli tecnici CLI
Output raw da terminale degli stessi flussi e della suite di test (dati inventati):

<details>
<summary>Mostra screenshot CLI e suite di test</summary>

Validazione di un CSV con anomalie:

![validate](docs/img/01-validate.png)

Normalizzazione multi-formato (`normalize` su CSV/YAML e `plan` su JSON):

![normalize-sources](docs/img/05-normalize-sources.png)

Piano in dry-run:

![plan](docs/img/02-dry-run-plan.png)

Apply, secondo plan idempotente e audit log:

![apply](docs/img/03-apply-idempotent.png)

Advisor AD in sola lettura (`advise` su export LDIF confrontato col piano, eseguito con `--today 2026-12-17` → `306` giorni di inattività per `hugo.demo`, vs `--today 2026-12-20` → `309` giorni in `01-ai-chat-ad-advisor.png`):

![ad-advisor](docs/img/06-ad-advisor.png)

Suite di test (`unittest`):

![tests](docs/img/04-tests.png)

</details>

## Estendere con un nuovo adapter
Implementare l'interfaccia `PamAdapter` (`adapters.py`) e registrarla in `--adapter` (`cli.py`):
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
Piano e diff sono calcolati sul risultato di `list_*`; normalizzazione, validazione e audit restano invariati.

## Sicurezza, dry-run, idempotenza, audit
* **Dry-run di default**: `plan`, e `apply` senza `--yes`, non modificano nulla.
* **Nessun piano se la validazione fallisce.**
* **Idempotenza**: il piano e' il diff tra stato desiderato e stato corrente; stato uguale = 0 azioni.
* **Audit JSONL** per ogni operazione (`ts`, `op`, `target`, `status`, `dry_run`, `detail`), senza password o token.
* Credenziali solo da variabili d'ambiente; verifica TLS attiva, CA personalizzabile con `SAFEGUARD_CA_FILE`.
* `--prune` e' esplicito: senza, nulla viene eliminato.
* L'advisor AD lavora esclusivamente in sola lettura su file export (LDIF/CSV); l'AI opzionale non modifica ne' approva alcuna operazione.

## Struttura repo
```text
src/pam_csv_provisioner/
  cli.py  sources.py  adexport.py  ad_advisor.py
  schema.py  validate.py  plan.py  adapters.py
  explain.py  llm.py  data/default_rules.json
examples/
  sample_accounts.csv  clean_accounts.csv
  sources/ (hr_export.csv, hr_mapping.{json,yaml}, inventory.json,
            inventory_mapping.json, ad_export.{ldif,csv}, ad_mapping.json)
docs/  architecture.md  img/*.png
tests/test_all.py
```
Esecuzione test (senza rete, con trasporto HTTP e LLM mockati):
```bash
/usr/bin/python3 -I -m unittest discover -v
```

## Documentazione pubblica
Il client `SafeguardRestAdapter` e' scritto da zero sulla base delle API REST pubbliche di One Identity Safeguard for Privileged Passwords (non testato su un'appliance Safeguard reale; anche l'adapter AD lavora solo su export sintetici LDIF/CSV e non e' provato su un Active Directory reale):
* API access (rSTS token + `Token/LoginResponse`): https://docs.oneidentity.com/bundle/safeguard-for-privileged-passwords_administration-guide_8.2/page/guides/administrationguide/faq-accessingtheapi.htm
* Query parameters (`filter`, `fields`): https://support.oneidentity.com/technical-documents/one-identity-safeguard-for-privileged-passwords/7.5/administration-guide/4
* Swagger dell'appliance: `https://<appliance>/service/core/swagger/`
* SDK ufficiale: https://github.com/OneIdentity/SafeguardDotNet

## Contatti
Per maggiori informazioni scrivere via mail: [luigidm91@gmail.com](mailto:luigidm91@gmail.com).

## Licenza
MIT (vedi `LICENSE`). Progetto personale di portfolio, reimplementazione generica scritta da zero da documentazione pubblica. Non affiliato ne' approvato dai vendor citati.

---

# English

## Table of contents
1. [Problem solved](#problem-solved) · 2. [Who is it for](#who-is-it-for) · 3. [Architecture](#architecture-1) · 4. [Installation](#installation-1) · 5. [Usage](#usage-1) · 6. [Multi-format source adapters](#multi-format-source-adapters) · 7. [Read-only Active Directory advisor](#read-only-active-directory-advisor) · 8. [Output and samples](#output-and-samples) · 9. [Adding a new adapter](#adding-a-new-adapter) · 10. [Safety, dry-run, idempotency, audit](#safety-dry-run-idempotency-audit) · 11. [Repo layout](#repo-layout) · 12. [Public documentation](#public-documentation) · 13. [Contact](#contact) · 14. [License](#license)

## Problem solved
In real PAM environments, entitlement requests arrive from **heterogeneous, messy sources** (HR CSV exports with arbitrary column names, JSON inventories, Active Directory LDIF/CSV exports). Entering them manually in **One Identity Safeguard** is slow and error-prone: duplicates, non-standard names, privileged grants without expiry or approval, ambiguous target assets.

`pam-csv-provisioner` is built to **automatically provision entitlements into One Identity Safeguard** through a deterministic pipeline:

**heterogeneous sources -> structured model -> validation -> diff plan -> provisioned entitlements (with audit)**

1. **Normalization (`sources.py`)**: source adapters map custom CSV files (JSON/YAML mapping), JSON payloads, and pre-exported AD LDIF/CSV files into a single canonical schema.
2. **Validation (`validate.py`)**: blocks duplicates, asset conflicts, naming violations, and privileged access without expiry or approval policy.
3. **Automated provisioning (`plan.py` + `SafeguardRestAdapter`)**: computes a diff against current state (dry-run by default), applies changes only with `--yes` idempotently, and writes a secret-free JSONL audit log.
4. **Static conversational UX preview (`ad_advisor.py`, `explain.py`)**: the chat-style screenshots are a **static UX preview** over **real outputs from one-shot CLI commands** (`ad_advisor.py`, `explain.py`), **not** an integrated chat web app. They show read-only AD export inspection (LDIF/CSV) plus normalization, validation, and dry-run diff review before `apply --yes`. Core provisioning remains deterministic; optional AI is disabled with `--no-ai`.

## Who is it for
IAM/PAM and operations teams managing bulk onboarding and alignment of privileged assets and entitlements on One Identity Safeguard who want automated, repeatable, and auditable checks before and after applying changes.

## Architecture
```mermaid
flowchart LR
    subgraph Sources["Heterogeneous sources"]
        CSV["CSV (custom columns)"]
        JSON["JSON inventory"]
        ADEXP["AD export (LDIF / CSV)"]
    end
    MAP[("JSON/YAML mapping")] --> NORM["Normalization<br/>(sources.py)"]
    Sources --> NORM
    NORM --> VAL["Validation<br/>(schema + rules)"]
    VAL -->|errors| STOP["Stop: no plan"]
    VAL --> PLAN["Plan / Diff<br/>vs current state"]
    PLAN -->|default| DR["Dry-run"]
    PLAN -->|"apply --yes"| AD[("PamAdapter")]
    AD --> MEM["InMemoryAdapter"]
    AD --> SG["SafeguardRestAdapter<br/>(One Identity Safeguard)"]
    AD --> AU[("Audit JSONL")]
    ADEXP -.->|read-only| ADV["ad_advisor.py<br/>orphans, empty groups,<br/>excess privilege, mismatch"]
    VAL -.-> ADV
    VAL -.-> AI["Optional AI agent<br/>(--no-ai: rules only)"]
    ADV -.-> AI
```

## Installation
Python standard library only (>= 3.9), no external dependencies, no virtualenv:
```bash
git clone https://github.com/luigidm9111/pam-csv-provisioner pam-csv-provisioner && cd pam-csv-provisioner
export PYTHONPATH=src
```

## Usage
```bash
# Validate canonical CSV
python3 -m pam_csv_provisioner validate examples/sample_accounts.csv --no-ai

# Normalize heterogeneous sources to canonical CSV
python3 -m pam_csv_provisioner normalize examples/sources/hr_export.csv --mapping examples/sources/hr_mapping.yaml

# Dry-run plan (from CSV, JSON, or AD export)
python3 -m pam_csv_provisioner plan examples/clean_accounts.csv --state /tmp/state.json --no-ai
python3 -m pam_csv_provisioner plan examples/sources/inventory.json --mapping examples/sources/inventory_mapping.json --no-ai

# Apply (only with --yes) and verify idempotency
python3 -m pam_csv_provisioner apply examples/clean_accounts.csv --state /tmp/state.json --audit /tmp/audit.jsonl --yes --no-ai
python3 -m pam_csv_provisioner plan  examples/clean_accounts.csv --state /tmp/state.json --no-ai   # "No changes"

# Read-only AD advisor on synthetic LDIF/CSV export compared against the plan
python3 -m pam_csv_provisioner advise examples/clean_accounts.csv --ad-export examples/sources/ad_export.ldif --no-ai
```
Main options: `--source-format auto|csv|json|ad`, `--mapping` (JSON/YAML), `--ad-export` (LDIF/CSV), `--rules`, `--adapter memory|safeguard`, `--state`, `--prune` (also delete managed accounts absent from the source), `--audit`, `--yes`, `--no-ai`, `--today YYYY-MM-DD`. Exit codes: `0` ok, `1` validation failed, `2` missing arguments, `3` apply error.

One Identity Safeguard REST adapter: `--adapter safeguard` with env vars `SAFEGUARD_HOST`, `SAFEGUARD_USER`, `SAFEGUARD_PASSWORD`, `SAFEGUARD_CA_FILE`. Optional AI layer: `LLM_API_BASE`, `LLM_API_KEY`, `LLM_MODEL`.

## Multi-format source adapters
`sources.py` converts all inputs into the internal schema (`account_name, asset_name, network_address, platform, role, access_policy, privileged, expires_on`) before running the same schema and rule checks:
* **CSV with arbitrary columns** + **JSON or YAML** mapping (`columns`, `defaults`, `value_map`, `lowercase`, `date_format`, `privileged_roles`).
* **JSON** (array of objects or `{"records": [...]}` with configurable mapping).
* **AD export (LDIF / CSV)** via `adexport.py`: generic read-only parser for pre-derived export files; maps groups matching `group_pattern` (e.g. `PAM-<asset>-<role>`) into entitlements and skips disabled accounts with a warning.

Synthetic samples live under `examples/sources/`: `hr_export.csv` (`hr_mapping.json`, `hr_mapping.yaml`), `inventory.json` (`inventory_mapping.json`), `ad_export.ldif`, `ad_export.csv`, `ad_mapping.json`.

## Read-only Active Directory advisor
`ad_advisor.py` performs **read-only** analysis on a pre-derived LDIF or CSV export (without connecting to a live AD) and emits severity-sorted alerts:
* `ORPHAN_ACCOUNT`: disabled directory accounts still in privileged/PAM groups, or plan accounts missing from the directory export.
* `EMPTY_GROUP`: LDIF groups with no members.
* `EXCESS_PRIVILEGE`: membership in built-in privileged groups (e.g. `Domain Admins`) or exceeding `max_pam_groups`.
* `STALE_ACCOUNT`: enabled accounts with `lastLogon` older than `stale_days` that still hold group memberships.
* `PLAN_MISMATCH`: differences between desired plan entitlements and AD group memberships.

Deterministic rules always run; when `LLM_API_KEY` is set and `--no-ai` is not passed, the AI agent summarizes findings into a brief action list without ever modifying the directory or plan. With `--no-ai` or on any LLM/network failure, output falls back to deterministic rules.

## Output and samples
### AI chat interface (UI preview backed by real engine output, synthetic data)
> Both screenshots below show a **static chat UX preview** over **real output** from one-shot CLI commands `advise`, `normalize`, and `plan` on synthetic sample files (not an integrated chat web app; no live AD/Safeguard connections). **Date reproducibility note:** `01-ai-chat-ad-advisor.png` uses `--today 2026-12-20` (`309` stale days for `hugo.demo`), whereas `06-ad-advisor.png` uses `--today 2026-12-17` (`306` days).

**Natural-language Active Directory audit** (read-only `ad_advisor` on `ad_export.ldif` compared against `clean_accounts.csv`):

![ai-chat-ad-advisor](docs/img/01-ai-chat-ad-advisor.png)

**Multi-format normalization and Safeguard dry-run plan** (`hr_export.csv`, `inventory.json`, `ad_export.ldif` -> idempotent diff with approval before `apply --yes`):

![ai-chat-provisioning-plan](docs/img/02-ai-chat-provisioning-plan.png)

### CLI technical details
Raw terminal captures for the underlying commands and test suite (invented data) live in `docs/img/`: `01-validate.png`, `05-normalize-sources.png`, `02-dry-run-plan.png`, `03-apply-idempotent.png`, `06-ad-advisor.png`, `04-tests.png` (expandable in the Italian section above).

## Adding a new adapter
Implement the `PamAdapter` interface (`adapters.py`: `list_assets`, `list_accounts`, `create_asset`, `update_asset`, `create_account`, `update_account`, `delete_account`) and register it under `--adapter` in `cli.py` (skeleton in the Italian section). Plan, diff, normalization, validation, and audit remain unchanged.

## Safety, dry-run, idempotency, audit
* **Dry-run by default**: `plan`, and `apply` without `--yes`, change nothing.
* **No plan when validation fails.**
* **Idempotency**: the plan is the diff between desired and current state; equal state = 0 actions.
* **JSONL audit** for every operation (`ts`, `op`, `target`, `status`, `dry_run`, `detail`), never passwords or tokens.
* Credentials from environment variables only; TLS verification on, custom CA via `SAFEGUARD_CA_FILE`.
* `--prune` is explicit: without it nothing is deleted.
* The AD advisor operates strictly read-only on export files (LDIF/CSV); the optional AI never alters or approves any change.

## Repo layout
See the layout tree in the Italian section. Tests (network-free, mocked HTTP and LLM transport):
```bash
/usr/bin/python3 -I -m unittest discover -v
```

## Public documentation
`SafeguardRestAdapter` is written from scratch from the public One Identity Safeguard for Privileged Passwords REST API documentation (not tested against a live Safeguard appliance; the AD advisor/adapter operates only on synthetic LDIF/CSV exports and has not been tested against a live Active Directory). Reference URLs are listed in the Italian section (API access guide, query parameters, appliance Swagger, official SafeguardDotNet SDK).

## Contact
For further information, please email [luigidm91@gmail.com](mailto:luigidm91@gmail.com).

## License
MIT (see `LICENSE`). Personal portfolio project, a generic reimplementation written from scratch from public documentation. Not affiliated with or endorsed by the vendors mentioned.
