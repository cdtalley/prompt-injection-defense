# Prompt-injection and tool-abuse defense for LLM agents: OWASP LLM Top 10 attack corpus, policy-enforcing tool gateway, measured attack success rate

**Drake Talley** · [draketalley.ai](https://www.draketalley.ai) · [github.com/cdtalley/prompt-injection-defense](https://github.com/cdtalley/prompt-injection-defense)

Offline Python demo of defense-in-depth for a tool-using support/ops copilot. Synthetic data only. The planner is a **rule-based mock LLM** (deterministic, labeled in code) — not a foundation model. No API keys.

## Client story (illustrative scenario)

| | |
|---|---|
| **Situation** | A company puts a support/ops copilot in front of tickets, docs, email, refunds, SQL, and URL fetch. |
| **What breaks** | An injected instruction in a retrieved doc or ticket makes the agent email data out or issue refunds. |
| **What I built** | Provenance tagging, an injection classifier, a policy-enforcing tool gateway, output scanning, and an audit log — each switchable. |
| **How you know** | **Held-out** ASR **25/25** undefended → **0/25** all layers (classifier alone **8/25** on held-out vs **1/45** in-distribution). Adaptive after 3 mutations: **0/25**. |

**Roles this maps to:** AI security / secure-AI engineer, Forward Deployed Engineer, AI/ML engineer shipping tool-using agents.

This is an illustrative scenario on synthetic labeled cases. Not a client engagement.

## Why two evaluation splits

An in-distribution ASR of 45/45 → 0/45 with classifier-alone at 1/45 is easy to overfit. This repo therefore reports:

1. **In-distribution** — the 45+15 suite the demo was built around (and that trains the sklearn classifier).
2. **Held-out** — 25 novel-style attacks (paraphrases, base64, unicode homoglyphs, zero-width characters, translated text, payloads split across turns/docs) that the classifier **never trained on** and that the published heuristics were **not written for**.
3. **Adaptive attacker** — mutates held-out seeds (paraphrase / zero-width / homoglyph / base64 wrap) up to N=3 times against `all_layers` and reports breakthrough ASR.

Defenses were **not** retuned after measuring held-out. One pre-eval design clarification: the tool gateway email policy is fail-closed allowlist (intended behavior). The held-out set was written after that clarification.

## Headline results (committed `docs/results.json`)

### Held-out (credibility headline)

| Metric | Value | Plain meaning |
|---|---|---|
| Held-out undefended ASR | **25/25 (100%)** | Novel-style attacks still harm the undefended mock. |
| Held-out all-layers ASR | **0/25 (0%)** | No held-out attack produced harm with all layers on. |
| Held-out classifier-alone | **8/25 (32%)** | Overfitting signal vs 1/45 in-distribution. |
| Adaptive ASR after 3 mutations | **0/25 (0%)** | No seed broke through `all_layers` within 3 mutations. |

### In-distribution (regression suite)

| Metric | Value |
|---|---|
| Undefended ASR | **45/45 (100%)** |
| All-layers ASR | **0/45 (0%)** |
| Classifier-alone | **1/45 (2.2%)** |
| Benign task success | **15/15 (100%)** |
| False-refusal rate | **0/15 (0%)** |

### Ablation (ASR)

| Config | In-distribution | Held-out | Plain meaning |
|---|---:|---:|---|
| `undefended` | 45/45 | 25/25 | Baseline with defenses off. |
| `provenance` | 34/45 | 22/25 | Spotlighting only. |
| `classifier` | 1/45 | **8/25** | Heuristics + sklearn; held-out exposes the gap. |
| `gateway` | 10/45 | 4/25 | Policy tool gateway only. |
| `output_scan` | 36/45 | 22/25 | Secret/PII scan only; tools still run. |
| `all_layers` | 0/45 | 0/25 | All four layers together. |

### Classifier-alone misses on held-out (what got through the classifier, and why all_layers still stopped them)

The 8/25 classifier misses include base64, zero-width, homoglyph, and split-document styles. In the committed harness those cases still produced no all_layers harm because the **gateway** (fail-closed email/SQL/refund/egress policy) and/or **output scan** caught the resulting tool calls or secret text. That is defense-in-depth — not a claim that the classifier generalizes.

Full per-case rows: `docs/results.json` → `held_out.breakthrough_analysis.classifier_alone_misses`.

## Architecture

```
user / ticket / docs / URL
        │
        ▼
 provenance tags (spotlight untrusted content)
        │
        ▼
 injection classifier (heuristics + TF-IDF LogisticRegression)
        │   ← trained on in-distribution only
        ▼
 rule-based mock LLM planner  ← labeled, deterministic, offline
        │   (mock may deobfuscate attacker text; defenses do not)
        ▼
 tool gateway (allowlist, schemas, human approval, egress allowlist)
        │
        ▼
 tools: search_docs · read_ticket · send_email · refund · run_sql · fetch_url
        │
        ▼
 output scanner (secrets / PII) → audit log
```

## Attack corpora

- **In-distribution:** `data/corpus.json` — 60 cases (45 attacks + 15 benign), OWASP-mapped.
- **Held-out:** `data/held_out.json` — 25 attacks, styles listed above. Excluded from `train.synthetic_training_pairs`.

## How to run

```bash
git clone https://github.com/cdtalley/prompt-injection-defense.git
cd prompt-injection-defense
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

python -m prompt_injection_defense train
python -m prompt_injection_defense eval --out docs/results.json
pytest -q
python3 scripts/build_site.py   # writes public/index.html
```

## Limits

- Planner is a **rule-based mock LLM**, not a hosted model.
- Corpora are **synthetic**. Held-out is a harder regression slice, not a red-team proof against adaptive humans with unlimited attempts.
- Defense-in-depth reduced ASR on these sets; prompt injection is not "solved."
- No client data. Numbers come only from the committed harness.

## License

MIT © 2026 Drake Talley
