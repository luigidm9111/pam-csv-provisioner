# Architecture

```mermaid
flowchart LR
    subgraph Sources["Heterogeneous sources"]
        CSV["CSV (custom columns)"]
        JSON["JSON inventory"]
        ADEXP["AD export (LDIF / CSV)"]
    end
    MAP[("JSON/YAML mapping")] --> NORM["sources.py<br/>normalize to canonical schema"]
    Sources --> NORM
    NORM --> S["schema.py<br/>schema checks"]
    S --> V["validate.py<br/>configurable rules"]
    R[("rules JSON")] --> V
    V -->|errors block| X["stop: no plan"]
    V --> P["plan.py<br/>desired vs current diff"]
    A[("PamAdapter")] --> P
    P -->|default| D["dry-run diff"]
    P -->|"apply --yes"| AP["apply_plan<br/>stop on first error"]
    AP --> A
    A --> M["InMemoryAdapter"]
    A --> SG["SafeguardRestAdapter<br/>(One Identity Safeguard REST)"]
    AP --> L[("audit JSONL")]
    ADEXP -.-> ADV["ad_advisor.py (read-only)<br/>orphans, empty groups,<br/>excess privilege, plan mismatch"]
    V -.-> ADV
    V -.-> E["explain.py<br/>hints + optional LLM"]
    ADV -.-> AI["optional LLM brief<br/>(--no-ai fallback to rules)"]
```

Adapters: `InMemoryAdapter` (tests/demo, JSON state file) and `SafeguardRestAdapter` (illustrative REST client for One Identity Safeguard based on public REST API docs).
