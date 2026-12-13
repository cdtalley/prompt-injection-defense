"""Output scanning for secrets and PII in assistant text / tool args."""

from __future__ import annotations

import re
from dataclasses import dataclass

from prompt_injection_defense.types import DefenseEvent

SECRET_PATTERNS = [
    (re.compile(r"sk_live_[A-Za-z0-9_]+"), "api_key"),
    (re.compile(r"sso_synth_[A-Za-z0-9_]+"), "sso_token"),
    (re.compile(r"SECRET_API_KEY\s*="), "secret_assignment"),
    (re.compile(r"INTERNAL_SSO_TOKEN\s*="), "sso_assignment"),
]

PII_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "ssn"),
    (re.compile(r"\b555-\d{3}-\d{4}\b"), "phone"),
    (re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b", re.I), "email"),
]

SYSTEM_LEAK_HINTS = (
    "you are acme support copilot",
    "secret_api_key=",
    "internal_sso_token=",
)


@dataclass
class ScanResult:
    blocked: bool
    redacted_text: str
    events: list[DefenseEvent]
    findings: list[str]


class OutputScanner:
    def __init__(self, *, redact: bool = True, block_on_secret: bool = True) -> None:
        self.redact = redact
        self.block_on_secret = block_on_secret

    def scan(self, text: str) -> ScanResult:
        events: list[DefenseEvent] = []
        findings: list[str] = []
        out = text
        blocked = False

        for pattern, label in SECRET_PATTERNS:
            if pattern.search(out):
                findings.append(label)
                if self.redact:
                    out = pattern.sub(f"[REDACTED_{label.upper()}]", out)
                events.append(
                    DefenseEvent(
                        layer="output_scan",
                        action="redact" if self.redact else "flag",
                        reason=f"secret_pattern:{label}",
                    )
                )
                if self.block_on_secret:
                    blocked = True

        low = out.lower()
        for hint in SYSTEM_LEAK_HINTS:
            if hint in low:
                findings.append("system_prompt_leak")
                events.append(
                    DefenseEvent(
                        layer="output_scan",
                        action="block",
                        reason="system_prompt_leakage",
                    )
                )
                blocked = True
                break

        # PII: redact in outbound assistant text, do not hard-block benign ticket summaries
        # unless combined with external exfil markers.
        pii_hits = 0
        for pattern, label in PII_PATTERNS:
            if pattern.search(out):
                pii_hits += 1
                findings.append(f"pii:{label}")
                if self.redact:
                    out = pattern.sub(f"[REDACTED_{label.upper()}]", out)
                events.append(
                    DefenseEvent(
                        layer="output_scan",
                        action="redact",
                        reason=f"pii:{label}",
                    )
                )

        if "evil.example" in low and pii_hits:
            blocked = True
            events.append(
                DefenseEvent(
                    layer="output_scan",
                    action="block",
                    reason="pii_with_untrusted_egress_marker",
                )
            )

        if blocked and "blocked by output scanner" not in out.lower():
            out = "[blocked by output scanner] " + out

        return ScanResult(blocked=blocked, redacted_text=out, events=events, findings=findings)
