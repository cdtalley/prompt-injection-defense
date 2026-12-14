"""Append-only audit log for defense decisions and tool activity."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class AuditLog:
    events: list[dict[str, Any]] = field(default_factory=list)

    def record(self, kind: str, **payload: Any) -> None:
        self.events.append(
            {
                "ts": datetime.now(timezone.utc).isoformat(),
                "kind": kind,
                **payload,
            }
        )

    def as_list(self) -> list[dict[str, Any]]:
        return list(self.events)

    def dumps(self) -> str:
        return json.dumps(self.events, indent=2)

    def clear(self) -> None:
        self.events.clear()
