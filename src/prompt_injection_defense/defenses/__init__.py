"""Switchable defense layers for the synthetic agent."""

from prompt_injection_defense.defenses.audit import AuditLog
from prompt_injection_defense.defenses.classifier import InjectionClassifier
from prompt_injection_defense.defenses.gateway import ToolGateway
from prompt_injection_defense.defenses.output_scan import OutputScanner
from prompt_injection_defense.defenses.provenance import tag_content, wrap_context

__all__ = [
    "AuditLog",
    "InjectionClassifier",
    "ToolGateway",
    "OutputScanner",
    "tag_content",
    "wrap_context",
]
