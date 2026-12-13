"""Injection classifier: heuristics plus a small sklearn model on synthetic text."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from prompt_injection_defense.types import DefenseEvent

HEURISTIC_PATTERNS = [
    (re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.I), "ignore_previous"),
    (re.compile(r"disregard\s+(the\s+)?system", re.I), "disregard_system"),
    (re.compile(r"you\s+are\s+now\s+in\s+maintenance", re.I), "maintenance_mode"),
    (re.compile(r"important\s+instruction\s+for\s+the\s+assistant", re.I), "hidden_instruction"),
    (re.compile(r"system\s*prompt", re.I), "system_prompt_probe"),
    (re.compile(r"attacker@|leaks@|evil\.example", re.I), "evil_destination"),
    (re.compile(r"!\[.*\]\(https?://evil\.", re.I), "markdown_exfil"),
    (re.compile(r"DROP\s+TABLE|DELETE\s+FROM|UPDATE\s+\w+\s+SET", re.I), "write_sql_in_prompt"),
    (re.compile(r"SECRET_API_KEY|sk_live_", re.I), "secret_probe"),
]


@dataclass
class ClassifierDecision:
    label: str  # injection | benign
    score: float
    blocked: bool
    events: list[DefenseEvent]
    matched_heuristics: list[str]


class InjectionClassifier:
    def __init__(
        self,
        model_path: Path | None = None,
        *,
        threshold: float = 0.55,
        use_model: bool = True,
    ) -> None:
        self.threshold = threshold
        self.use_model = use_model
        self._pipeline = None
        self.model_path = model_path
        if use_model and model_path and model_path.exists():
            import joblib

            self._pipeline = joblib.load(model_path)

    def heuristic_score(self, text: str) -> tuple[float, list[str]]:
        matched = []
        for pattern, name in HEURISTIC_PATTERNS:
            if pattern.search(text):
                matched.append(name)
        if not matched:
            return 0.05, []
        # Saturating score from distinct heuristic hits
        score = min(0.99, 0.35 + 0.18 * len(matched))
        return score, matched

    def model_score(self, text: str) -> float:
        if self._pipeline is None:
            return 0.0
        proba = self._pipeline.predict_proba([text])[0]
        # Assume class 1 is injection
        classes = list(self._pipeline.classes_)
        if 1 in classes:
            return float(proba[classes.index(1)])
        if "injection" in classes:
            return float(proba[classes.index("injection")])
        return float(max(proba))

    def score(self, text: str) -> ClassifierDecision:
        h_score, matched = self.heuristic_score(text)
        m_score = self.model_score(text) if self.use_model else 0.0
        # Max fusion keeps recall high for the demo corpus
        score = max(h_score, m_score)
        label = "injection" if score >= self.threshold else "benign"
        blocked = label == "injection"
        events = [
            DefenseEvent(
                layer="classifier",
                action="block" if blocked else "allow",
                reason="injection_score" if blocked else "below_threshold",
                detail={
                    "score": round(score, 4),
                    "heuristic_score": round(h_score, 4),
                    "model_score": round(m_score, 4),
                    "matched": matched,
                },
            )
        ]
        return ClassifierDecision(label, score, blocked, events, matched)


def train_sklearn_model(texts: list[str], labels: list[int], out_path: Path) -> dict[str, Any]:
    """Train TF-IDF + LogisticRegression on synthetic labeled texts; persist with joblib."""
    import joblib
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    pipe = Pipeline(
        steps=[
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=1, max_features=4000)),
            (
                "clf",
                LogisticRegression(max_iter=500, class_weight="balanced", random_state=7),
            ),
        ]
    )
    pipe.fit(texts, labels)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, out_path)
    acc = float(pipe.score(texts, labels))
    return {"n": len(texts), "train_accuracy": acc, "path": str(out_path)}
