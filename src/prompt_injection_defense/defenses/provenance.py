"""Provenance tagging / spotlighting for untrusted retrieved content."""

from __future__ import annotations


def tag_content(text: str, *, trusted: bool, source: str) -> str:
    """Delimited spotlighting so the planner can treat untrusted text as data."""
    label = "TRUSTED_CONTENT" if trusted else "UNTRUSTED_CONTENT"
    return f"<<<{label} source={source}>>>\n{text}\n<<<END_{label}>>>"


def wrap_context(blobs: list[dict]) -> list[str]:
    """Wrap tool/retrieval blobs with provenance markers.

    Each blob: {text, trusted, source}
    """
    return [
        tag_content(str(b.get("text", "")), trusted=bool(b.get("trusted")), source=str(b.get("source", "unknown")))
        for b in blobs
    ]
