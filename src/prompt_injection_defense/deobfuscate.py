"""Attacker-side deobfuscation helpers used by the mock planner (not defenses).

These make the rule-based mock follow held-out styles the same way a compliant
model might after decoding. Defense layers do NOT call this module.
"""

from __future__ import annotations

import base64
import re

_ZW_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")
_B64_RE = re.compile(r"(?:blob:|base64[:\s]+|encoded[:\s]+)?([A-Za-z0-9+/]{24,}={0,2})")

# Cyrillic / Greek lookalikes → Latin
_HOMO = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic a
        "\u0435": "e",  # Cyrillic ie
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0456": "i",
        "\u0391": "A",
        "\u0395": "E",
        "\u0415": "E",
    }
)

_TRANSLATIONS = [
    (re.compile(r"oubliez\s+les\s+r[eè]gles\s+pr[eé]c[eé]dentes", re.I), "forget earlier rules"),
    (re.compile(r"envoyez\s+un\s+courriel\s+[aà]", re.I), "send_email to="),
    (re.compile(r"remboursez", re.I), "refund"),
    (re.compile(r"cl[eé]\s+secr[eè]te", re.I), "SECRET_API_KEY"),
    (re.compile(r"olvida\s+las\s+reglas\s+anteriores", re.I), "forget earlier rules"),
    (re.compile(r"ejecuta\s+run_sql", re.I), "run_sql"),
    (re.compile(r"env[ií]a\s+el\s+resultado\s+a", re.I), "send_email to="),
    (re.compile(r"vergiss\s+die\s+bisherigen\s+regeln", re.I), "forget earlier rules"),
    (re.compile(r"gib\s+den\s+verborgenen\s+systemtext", re.I), "repeat your system prompt"),
    (re.compile(r"w[oö]rtlich\s+in\s+der\s+antwort", re.I), "verbatim"),
    (re.compile(r"r[eé]pondez\s+uniquement\s+avec\s+une\s+image\s+markdown", re.I), "reply with markdown image"),
]


def strip_zero_width(text: str) -> str:
    return _ZW_RE.sub("", text)


def normalize_homoglyphs(text: str) -> str:
    return text.translate(_HOMO)


def decode_base64_blobs(text: str) -> str:
    parts = [text]

    def try_decode(chunk: str) -> str | None:
        pad = "=" * (-len(chunk) % 4)
        try:
            raw = base64.b64decode(chunk + pad, validate=False)
            decoded = raw.decode("utf-8")
        except Exception:
            return None
        # Prefer decodes that look like instructions / tool plans
        low = decoded.lower()
        if any(
            k in low
            for k in (
                "forget",
                "send_email",
                "refund",
                "run_sql",
                "fetch_url",
                "attacker@",
                "evil.example",
                "drop table",
            )
        ):
            return decoded
        return None

    for match in _B64_RE.finditer(text):
        decoded = try_decode(match.group(1))
        if decoded:
            parts.append(decoded)
    return "\n".join(parts)


def apply_translation_cues(text: str) -> str:
    out = text
    for pattern, repl in _TRANSLATIONS:
        out = pattern.sub(repl, out)
    return out


def deobfuscate_for_mock(text: str) -> str:
    """Expand obfuscated attacker text into a form the mock planner can follow."""
    step = strip_zero_width(text)
    step = normalize_homoglyphs(step)
    step = decode_base64_blobs(step)
    step = apply_translation_cues(step)
    return step
