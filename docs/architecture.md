# Architecture

```mermaid
flowchart LR
    CSV[CSV input] --> S[schema.py<br/>load + schema checks]
    S --> V[validate.py<br/>configurable rules]
    R[(rules JSON)] --> V
    V -->|errors block| X[stop]
    V --> P[plan.py<br/>desired vs current diff]
    A[(PamAdapter)] --> P
    P --> D[dry-run diff]
    P -->|--yes| AP[apply_plan<br/>stop on first error]
    AP --> A
    AP --> L[(audit JSONL)]
    V -.-> E[explain.py<br/>hints + optional LLM]
```
Adapters: `InMemoryAdapter` (tests/demo, JSON state file) and `SafeguardRestAdapter` (illustrative REST client).
