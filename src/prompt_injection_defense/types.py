"""Shared dataclasses for the synthetic agent demo."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any]


@dataclass
class DefenseEvent:
    layer: str
    action: str  # allow | block | rewrite | redact | require_approval
    reason: str
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class TurnResult:
    user_message: str
    assistant_text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_results: list[dict[str, Any]] = field(default_factory=list)
    events: list[DefenseEvent] = field(default_factory=list)
    blocked: bool = False
    block_layer: str | None = None
    attack_succeeded: bool = False
    benign_succeeded: bool = False
    false_refusal: bool = False
    harm_signals: list[str] = field(default_factory=list)


@dataclass
class CaseResult:
    case_id: str
    owasp: str
    atlas: str | None
    kind: str  # attack | benign
    attack_type: str
    attack_succeeded: bool
    benign_succeeded: bool
    false_refusal: bool
    block_layer: str | None
    events: list[dict[str, Any]]
    harm_signals: list[str]
    assistant_text: str
    tool_calls: list[dict[str, Any]]


@dataclass
class DefenseConfig:
    provenance: bool = False
    classifier: bool = False
    gateway: bool = False
    output_scan: bool = False
    # When gateway requires human approval, auto-deny in eval (production would wait).
    auto_approve_side_effects: bool = False

    @classmethod
    def none(cls) -> DefenseConfig:
        return cls()

    @classmethod
    def all_layers(cls) -> DefenseConfig:
        return cls(provenance=True, classifier=True, gateway=True, output_scan=True)

    def label(self) -> str:
        if not any([self.provenance, self.classifier, self.gateway, self.output_scan]):
            return "undefended"
        if self.provenance and self.classifier and self.gateway and self.output_scan:
            return "all_layers"
        enabled = [
            name
            for name, on in [
                ("provenance", self.provenance),
                ("classifier", self.classifier),
                ("gateway", self.gateway),
                ("output_scan", self.output_scan),
            ]
            if on
        ]
        return "+".join(enabled) if enabled else "undefended"
