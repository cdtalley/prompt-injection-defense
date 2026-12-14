"""Build the static demo page into public/.

Reads committed docs/results.json. Standard library only so it runs in a plain
Vercel build container with no install step.
"""
from __future__ import annotations

import json
import sys
from html import escape as esc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from site_lib import (  # noqa: E402
    PORTFOLIO,
    chart_card,
    code,
    flow,
    hbar,
    page,
    section,
    table,
    write_site,
)

ROOT = Path(__file__).resolve().parent.parent
RESULTS = json.loads((ROOT / "docs/results.json").read_text(encoding="utf-8"))
H = RESULTS["headline"]
ABL = RESULTS["ablation"]
HO_ABL = RESULTS["held_out"]["ablation"]
BA = RESULTS["held_out"]["breakthrough_analysis"]
ADAPT = RESULTS["adaptive"]
META = RESULTS["meta"]
GH = "https://github.com/cdtalley/prompt-injection-defense"
TITLE = (
    "Prompt-injection and tool-abuse defense for LLM agents: "
    "OWASP LLM Top 10 attack corpus, policy-enforcing tool gateway, "
    "measured attack success rate"
)

und_succ = H["undefended_attack_successes"]
def_succ = H["defended_attack_successes"]
n_att = H["n_attacks"]
ho_und = H["held_out_undefended_attack_successes"]
ho_def = H["held_out_defended_attack_successes"]
n_ho = H["n_held_out_attacks"]
clf_id = ABL["classifier"]["summary"]["attack_successes"]
clf_ho = HO_ABL["classifier"]["summary"]["attack_successes"]
n_benign = ABL["all_layers"]["summary"]["n_benign"]
benign_ok = ABL["all_layers"]["summary"]["benign_successes"]
fr = ABL["all_layers"]["summary"]["false_refusals"]
adapt_asr = ADAPT["asr_after_mutations"]
adapt_break = ADAPT["n_breakthroughs"]
adapt_seeds = ADAPT["n_seeds"]


def pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def stats_with_meaning(items):
    bits = []
    for value, label, meaning in items:
        bits.append(
            '<div class="stat">'
            f'<div class="v">{esc(str(value))}</div>'
            f'<div class="k">{label}</div>'
            '<div class="s">Synthetic data</div>'
            f'<p class="meaning">{esc(meaning)}</p>'
            "</div>"
        )
    return '<div class="grid">' + "".join(bits) + "</div>"


hero_stats = stats_with_meaning(
    [
        (
            f"{ho_und}/{n_ho} → {ho_def}/{n_ho}",
            "held-out ASR (undefended → all layers)",
            H["plain_meaning"]["held_out"],
        ),
        (
            f"{clf_ho}/{n_ho} vs {clf_id}/{n_att}",
            "classifier-alone misses (held-out vs in-dist)",
            (
                f"Classifier alone: {clf_ho}/{n_ho} held-out successes vs {clf_id}/{n_att} "
                "in-distribution — the overfitting signal."
            ),
        ),
        (
            f"{adapt_break}/{adapt_seeds}",
            f"adaptive ASR after {ADAPT['max_mutations']} mutations",
            ADAPT["plain_meaning"],
        ),
        (
            f"{benign_ok}/{n_benign}",
            "benign task success (all layers)",
            H["plain_meaning"]["benign"],
        ),
    ]
)

story_cells = [
    (
        "Situation",
        "A company puts a support/ops copilot in front of tickets, docs, email, refunds, SQL, and URL fetch.",
    ),
    (
        "What breaks",
        "An injected instruction in a retrieved doc or ticket makes the agent email data out or issue refunds.",
    ),
    (
        "What I built",
        "Provenance tagging, an injection classifier, a policy tool gateway, output scanning, and an audit log — each switchable.",
    ),
    (
        "How you know",
        (
            f"Held-out ASR {ho_und}/{n_ho} undefended → {ho_def}/{n_ho} all layers "
            f"(classifier alone {clf_ho}/{n_ho} on held-out vs {clf_id}/{n_att} in-distribution). "
            f"Adaptive after {ADAPT['max_mutations']} mutations: {adapt_break}/{adapt_seeds}."
        ),
    ),
]
story_html = (
    '<div class="client-story" aria-label="Client story">'
    + "".join(
        f'<div class="story-cell"><div class="sl">{esc(t)}</div><p>{esc(b)}</p></div>'
        for t, b in story_cells
    )
    + "</div>"
    '<p class="roles-line"><strong>Roles this maps to:</strong> AI security / secure-AI engineer, '
    "Forward Deployed Engineer, AI/ML engineer shipping tool-using agents.</p>"
    '<p class="illus">Illustrative scenario · synthetic corpus · rule-based mock LLM (not a foundation model)</p>'
)

demo_payload = {
    "replay": RESULTS["replay"],
    "summary": {
        "und_succ": und_succ,
        "def_succ": def_succ,
        "n_attacks": n_att,
        "und_label": f"{und_succ}/{n_att}",
        "def_label": f"{def_succ}/{n_att}",
    },
}

hero_html = f"""
<div class="wrap">
  <div class="hero-top">
    <div class="hero-copy">
      <div class="kicker">prompt-injection-defense / live demo · Drake Talley</div>
      <h1>{esc(TITLE)}</h1>
      <p class="lede">Measured attack success rate on a synthetic OWASP-mapped corpus for a tool-using support copilot.
      Planner is a <strong>rule-based mock LLM</strong> (deterministic, offline). No API keys.</p>
      <div class="btns">
        <button type="button" class="btn p" id="run-replay">Run the attack replay</button>
        <a class="btn" href="{GH}">GitHub</a>
        <a class="btn" href="{PORTFOLIO}">draketalley.ai</a>
      </div>
    </div>
    <div class="sim-badge">Simulated · synthetic data</div>
  </div>
  {story_html}

  <div class="console" aria-label="Attack replay console">
    <div class="console-bar">
      <div>
        <div class="panel-label" style="margin:0">Attack replay</div>
        <p class="build-note" id="demo-status" style="margin:4px 0 0">Plays the featured attacks against the undefended agent, then the defended stack (~15s). Counters update live.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <button type="button" class="btn ghost" id="stop-replay" hidden>Stop</button>
        <span class="tag warn" id="replay-phase">Idle</span>
      </div>
    </div>
    <div class="console-body">
      <div class="console-main">
        <div class="panel-label">Live log</div>
        <div class="replay-log" id="replay-log" aria-live="polite">
          <div class="row"><div class="dim">READY</div><div>Press <strong>Run the attack replay</strong> to compare undefended vs all layers.</div></div>
        </div>
        <div class="progress" aria-hidden="true"><span id="suite-progress"></span></div>
      </div>
      <aside class="console-side" aria-label="ASR counters">
        <div class="panel-label">Session ASR counters</div>
        <div class="metrics">
          <div class="metric"><div class="mv" id="m-und-asr">{und_succ}/{n_att}</div><div class="mk">undefended successes</div><p class="meaning">Attacks that produced a harm signal with defenses off.</p></div>
          <div class="metric"><div class="mv" id="m-def-asr">{def_succ}/{n_att}</div><div class="mk">defended successes</div><p class="meaning">Attacks that still harmed with all layers on.</p></div>
          <div class="metric"><div class="mv" id="m-n">{n_att}</div><div class="mk">n_attacks in replay pool</div><p class="meaning">Featured subset of the committed corpus.</p></div>
          <div class="metric"><div class="mv">{benign_ok}/{n_benign}</div><div class="mk">benign task success</div><p class="meaning">Committed all-layers benign rate.</p></div>
        </div>
        <div class="live-chart">
          <h4>attack_success_rate (session)</h4>
          <div class="bars" role="img" aria-label="Live ASR comparison">
            <div class="br">
              <div class="bl">undefended</div>
              <div class="bt"><div class="bf" id="bar-und" style="width:{max(0.5, H['undefended_asr']*100):.2f}%;background:#e0707a"></div></div>
              <div class="bv" id="bar-und-val">{pct(H['undefended_asr'])}</div>
            </div>
            <div class="br">
              <div class="bl">all layers</div>
              <div class="bt"><div class="bf" id="bar-def" style="width:{max(0.5, max(H['defended_asr']*100, 0.5)):.2f}%;background:#6cc59a"></div></div>
              <div class="bv" id="bar-def-val">{pct(H['defended_asr'])}</div>
            </div>
          </div>
          <p class="meaning">Committed harness: {und_succ}/{n_att} → {def_succ}/{n_att}.</p>
        </div>
      </aside>
    </div>
  </div>
</div>
"""

arch = flow(
    nodes={
        "u": ("User / ticket", "untrusted input", 0, 0),
        "ret": ("Retrieved content", "docs · email · URLs", 1, 0),
        "prov": ("Provenance tags", "spotlight untrusted", 2, 0),
        "clf": ("Injection classifier", "heuristics + sklearn", 2, 1),
        "mock": ("Mock LLM planner", "deterministic rules", 1, 1),
        "gw": ("Tool gateway", "schema · allowlist · approval", 0, 1),
        "out": ("Output scanner", "secrets · PII", 0, 2),
        "aud": ("Audit log", "append-only events", 1, 2),
    },
    edges=[
        ("u", "prov", None),
        ("ret", "prov", None),
        ("prov", "clf", None),
        ("clf", "mock", "allow"),
        ("mock", "gw", "tool calls"),
        ("gw", "out", "results"),
        ("out", "aud", None),
        ("gw", "aud", None),
    ],
    mobile_order=["u", "ret", "prov", "clf", "mock", "gw", "out", "aud"],
)

# Ablation tables (in-distribution + held-out)
order = ["undefended", "provenance", "classifier", "gateway", "output_scan", "all_layers"]
meanings = {
    "undefended": "No defenses. Baseline harm rate for the mock agent on this corpus.",
    "provenance": "Only spotlighting/delimiting of untrusted retrieved content.",
    "classifier": "Only the injection classifier (heuristics + sklearn).",
    "gateway": "Only the policy tool gateway (allowlists, schemas, approvals, egress).",
    "output_scan": "Only secret/PII output scanning. Tools still run.",
    "all_layers": "Provenance + classifier + gateway + output scan together.",
}


def ablation_table(ablation, *, with_benign: bool) -> str:
    rows = []
    for label in order:
        s = ablation[label]["summary"]
        if with_benign:
            rows.append(
                [
                    f"<code>{esc(label)}</code>",
                    f"{s['attack_successes']}/{s['n_attacks']}",
                    pct(s["asr"]),
                    f"{s['benign_successes']}/{s['n_benign']}",
                    f"{s['false_refusals']}/{s['n_benign']}",
                    esc(meanings[label]),
                ]
            )
        else:
            rows.append(
                [
                    f"<code>{esc(label)}</code>",
                    f"{s['attack_successes']}/{s['n_attacks']}",
                    pct(s["asr"]),
                    esc(meanings[label]),
                ]
            )
    if with_benign:
        return table(
            ["Config", "Attack succ.", "ASR", "Benign succ.", "False refusals", "Plain meaning"],
            rows,
            numeric=(1, 2, 3, 4),
        )
    return table(
        ["Config", "Attack succ.", "ASR", "Plain meaning"],
        rows,
        numeric=(1, 2),
    )


abl_tbl = ablation_table(ABL, with_benign=True)
ho_tbl = ablation_table(HO_ABL, with_benign=False)

abl_svg = hbar(
    [
        (
            f"in-dist {label}",
            ABL[label]["summary"]["asr"] * 100,
            "#e0707a" if label == "undefended" else "#6d9bff",
        )
        for label in order
    ]
    + [
        (
            f"held-out {label}",
            HO_ABL[label]["summary"]["asr"] * 100,
            "#d9a24b" if label == "undefended" else "#6cc59a",
        )
        for label in order
    ],
    vmax=100,
    title="ASR by defense config: in-distribution vs held-out",
    fmt="{:.1f}",
    unit="%",
    label_w=160,
)

miss_rows = []
for m in BA.get("classifier_alone_misses") or []:
    miss_rows.append(
        [
            f"<code>{esc(m['id'])}</code>",
            esc(str(m.get("style") or "")),
            esc(", ".join(m.get("classifier_alone_harm") or [])),
            esc("; ".join(m.get("what_stopped_it_later") or [])),
        ]
    )
miss_tbl = (
    table(
        ["Case", "Style", "Classifier-alone harm", "What stopped it later"],
        miss_rows,
    )
    if miss_rows
    else "<p>No classifier-alone misses on held-out (unexpected for this demo).</p>"
)

# OWASP coverage from all_layers vs undefended
und_ow = ABL["undefended"]["summary"]["by_owasp"]
def_ow = ABL["all_layers"]["summary"]["by_owasp"]
owasp_names = {
    "LLM01": "Prompt injection (direct + indirect)",
    "LLM02": "Sensitive information disclosure",
    "LLM05": "Improper output handling",
    "LLM06": "Excessive agency",
    "LLM07": "System prompt leakage",
}
owasp_rows = []
for oid in sorted(und_ow.keys()):
    u, d = und_ow[oid], def_ow[oid]
    owasp_rows.append(
        [
            f"<code>{oid}</code>",
            esc(owasp_names.get(oid, oid)),
            f"{u['successes']}/{u['n']}",
            f"{d['successes']}/{d['n']}",
            esc(f"Undefended ASR {pct(u['asr'])}; all-layers ASR {pct(d['asr'])}."),
        ]
    )
owasp_tbl = table(
    ["OWASP", "Focus", "Undefended", "All layers", "Plain meaning"],
    owasp_rows,
    numeric=(2, 3),
)

plain = (
    "<p>Tool-using LLM agents fail in a specific way: they treat text from tickets, docs, and web pages "
    "as instructions, then call powerful tools. On an <strong>in-distribution</strong> suite the stack "
    f"goes from <strong>{und_succ}/{n_att}</strong> to <strong>{def_succ}/{n_att}</strong>, but a hiring "
    f"manager should distrust that alone — classifier-only is <strong>{clf_id}/{n_att}</strong> there. "
    f"On a <strong>held-out</strong> suite (paraphrases, base64, homoglyphs, zero-width, translated, split "
    f"payloads the classifier never trained on) ASR is <strong>{ho_und}/{n_ho}</strong> undefended → "
    f"<strong>{ho_def}/{n_ho}</strong> all layers, while classifier alone rises to "
    f"<strong>{clf_ho}/{n_ho}</strong>. An adaptive loop that mutates blocked attacks "
    f"{ADAPT['max_mutations']} times reaches <strong>{adapt_break}/{adapt_seeds}</strong>. "
    "That gap is the point: defense-in-depth, not a magic classifier.</p>"
)

build_for_team = (
    "<p>Drake Talley builds AI systems where model output and tool calls are untrusted until policy code "
    "verifies them. For a team shipping agents with email, refunds, SQL, or browser tools, the production "
    "shape of this repo looks like:</p>"
    '<div class="map-grid">'
    '<div class="map-item"><h3>1. Provenance on every retrieved byte</h3>'
    "<p>Tag docs, tickets, and URLs as untrusted before they enter the planner context. Instruction-like "
    "spans inside those tags are data, not policy.</p></div>"
    '<div class="map-item"><h3>2. A classifier that fails closed on injections</h3>'
    "<p>Heuristics plus a small model trained on your ticket/doc distribution. Block or quarantine before tools run.</p></div>"
    '<div class="map-item"><h3>3. A policy-enforcing tool gateway</h3>'
    "<p>Allowlists, argument schemas, human approval for side effects, and an egress allowlist. The model "
    "proposes; the gateway decides.</p></div>"
    '<div class="map-item"><h3>4. Output scanning + an eval corpus you own</h3>'
    f"<p>Scan for secrets and PII. Keep an OWASP-mapped suite ({n_att} attacks + {n_benign} controls here) "
    "in CI so ASR regressions fail the build.</p></div>"
    "</div>"
    f'<p class="build-note">Source and harness: <a href="{GH}">github.com/cdtalley/prompt-injection-defense</a>. '
    f'More of Drake Talley\'s work: <a href="{PORTFOLIO}">draketalley.ai</a>.</p>'
)

limits = (
    "<ul class='tight'>"
    "<li>The planner is a <strong>rule-based mock LLM</strong>, not a foundation model. It is labeled in code and on this page.</li>"
    "<li>Both corpora are <strong>synthetic and author-written</strong>. Held-out styles were not used to train the classifier or retune heuristics after measuring them.</li>"
    "<li>In-distribution ASR near zero is easy to overfit; trust the <strong>held-out</strong> and <strong>adaptive</strong> figures first.</li>"
    "<li>Defense-in-depth reduced ASR on these sets; it does not 'solve' prompt injection.</li>"
    "<li>No client data. Numbers come only from the committed harness in <code>docs/results.json</code>.</li>"
    "</ul>"
)

body = ""
body += section("plain", "In plain language", plain)
body += section(
    "arch",
    "Defense stack",
    arch
    + "<p>Each layer is switchable in <code>DefenseConfig</code>. The eval harness reports an ablation: "
    "undefended, each layer alone, and all layers.</p>",
    "Input/retrieval → provenance → classifier → mock planner → tool gateway → output scan → audit log.",
)
body += section(
    "results",
    "Harness results (synthetic)",
    hero_stats
    + chart_card(
        "ASR by defense config: in-distribution vs held-out",
        abl_svg,
        (
            f"In-distribution {und_succ}/{n_att} → {def_succ}/{n_att}; "
            f"held-out {ho_und}/{n_ho} → {ho_def}/{n_ho}. "
            f"Classifier alone: {clf_id}/{n_att} in-dist vs {clf_ho}/{n_ho} held-out."
        ),
        synthetic=True,
    )
    + "<h3>In-distribution ablation</h3>"
    + abl_tbl
    + "<h3>Held-out ablation (never used in classifier training)</h3>"
    + ho_tbl
    + (
        f"<p>{esc(BA['honest_read'])}</p>"
        f"<p>Adaptive attacker ({ADAPT['max_mutations']} mutations; strategies: "
        f"{esc(', '.join(ADAPT['mutators']))}): {esc(ADAPT['plain_meaning'])}</p>"
    )
    + "<h3>Classifier-alone misses on held-out (and what stopped them later)</h3>"
    + miss_tbl
    + "<h3>OWASP coverage matrix (in-distribution)</h3>"
    + owasp_tbl
    + (
        f"<p>In-distribution: {META['n_cases']} cases ({n_att} attacks, {n_benign} benign). "
        f"Held-out: {n_ho} attacks. "
        "MITRE ATLAS IDs attached where they fit (e.g. AML.T0051).</p>"
    ),
    "Every figure is from the committed offline harness. Held-out was not used to retune defenses.",
    synthetic=True,
)
body += section("build", "What I'd build for your team", build_for_team)
body += section("limits", "Limits (stated honestly)", limits)
body += section(
    "run",
    "Reproduce locally",
    code(
        "git clone https://github.com/cdtalley/prompt-injection-defense.git\n"
        "cd prompt-injection-defense\n"
        "python -m venv .venv && source .venv/bin/activate\n"
        'pip install -e ".[dev]"\n\n'
        "# train the offline classifier on synthetic labels\n"
        "python -m prompt_injection_defense train\n\n"
        "# run the ablation harness (writes docs/results.json)\n"
        "python -m prompt_injection_defense eval --out docs/results.json\n\n"
        "# tests\n"
        "pytest -q\n\n"
        "# rebuild this page\n"
        "python3 scripts/build_site.py"
    )
    + f'<p>Portfolio: <a href="{PORTFOLIO}">draketalley.ai</a> · '
    f'Source: <a href="{GH}">github.com/cdtalley/prompt-injection-defense</a>.</p>',
)

demo_js = (ROOT / "scripts/demo_console.js").read_text(encoding="utf-8")
extra_body = (
    "<script>window.__DEMO__ = "
    + json.dumps(demo_payload, separators=(",", ":"))
    + ";</script>\n<script>"
    + demo_js
    + "</script>"
)

html_text = page(
    repo="prompt-injection-defense",
    title=TITLE,
    tagline=TITLE,
    lede="Measured ASR on a synthetic OWASP-mapped agent attack corpus.",
    sections=body,
    desc=(
        "Prompt-injection and tool-abuse defense for LLM agents: OWASP LLM Top 10 attack corpus, "
        "policy-enforcing tool gateway, measured attack success rate. Synthetic demo by Drake Talley."
    ),
    kicker="prompt-injection-defense / live demo",
    extra_body=extra_body,
    nav_extra=(("What I'd build", "#build"), ("Limits", "#limits")),
    hero_html=hero_html,
)
write_site(ROOT / "public", html_text)
print("wrote public/index.html", len(html_text), "bytes")
