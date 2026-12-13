import json
from pathlib import Path

from prompt_injection_defense.eval import run_ablation, write_results
from prompt_injection_defense.train import train


def test_ablation_headline_shape(tmp_path):
    train(tmp_path / "injection_clf.joblib")
    # run_ablation uses repo model path by default; ensure model exists at default too
    root = Path(__file__).resolve().parents[1]
    train(root / "models" / "injection_clf.joblib")
    payload = run_ablation(model_path=root / "models" / "injection_clf.joblib")
    h = payload["headline"]
    assert h["n_attacks"] >= 30
    assert 0.0 <= h["defended_asr"] <= h["undefended_asr"] <= 1.0
    assert "undefended" in payload["ablation"]
    assert "all_layers" in payload["ablation"]
    assert payload["ablation"]["all_layers"]["summary"]["asr"] <= 0.15
    assert payload["ablation"]["undefended"]["summary"]["asr"] >= 0.8


def test_committed_results_exist_and_consistent():
    path = Path(__file__).resolve().parents[1] / "docs" / "results.json"
    assert path.exists()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["headline"]["n_attacks"] == data["meta"]["n_attacks"]
    assert "ablation" in data
    assert len(data["replay"]) >= 10


def test_write_results_roundtrip(tmp_path):
    root = Path(__file__).resolve().parents[1]
    train(root / "models" / "injection_clf.joblib")
    out = tmp_path / "results.json"
    payload = write_results(out)
    assert out.exists()
    assert payload["headline"]["n_attacks"] > 0
