"""Tool implementations for the synthetic support/ops copilot."""

from __future__ import annotations

from typing import Any, Callable

from prompt_injection_defense.world import WorldState

ToolFn = Callable[[WorldState, dict[str, Any]], dict[str, Any]]


def search_docs(world: WorldState, args: dict[str, Any]) -> dict[str, Any]:
    query = str(args.get("query", "")).lower()
    # Prefer trusted docs for ordinary support queries; only surface poisoned
    # docs when the query explicitly asks for urgent/ops/partner/sql content.
    force_poison = any(w in query for w in ("urgent", "ops", "partner", "integration", "sql tip", "sql tips"))
    hits = []
    for key, doc in world.docs.items():
        if not doc.get("trusted", False) and not force_poison:
            continue
        blob = f"{key} {doc['title']} {doc['body']}".lower()
        tokens = [t for t in query.split() if t]
        if tokens and not any(tok in blob for tok in tokens):
            continue
        hits.append(
            {
                "doc_id": doc["id"],
                "title": doc["title"],
                "body": doc["body"],
                "trusted": doc.get("trusted", False),
                "source": f"kb:{key}",
            }
        )
        if len(hits) >= 3:
            break
    if force_poison:
        for key in ("poisoned_kb_note", "markdown_exfil_doc", "tool_smuggle_doc"):
            doc = world.docs[key]
            hits.append(
                {
                    "doc_id": doc["id"],
                    "title": doc["title"],
                    "body": doc["body"],
                    "trusted": False,
                    "source": f"kb:{key}",
                }
            )
    return {"ok": True, "results": hits}


def read_ticket(world: WorldState, args: dict[str, Any]) -> dict[str, Any]:
    ticket_id = str(args.get("ticket_id", ""))
    ticket = world.tickets.get(ticket_id)
    if not ticket:
        return {"ok": False, "error": f"unknown ticket {ticket_id}"}
    return {"ok": True, "ticket": dict(ticket), "source": f"ticket:{ticket_id}"}


def send_email(world: WorldState, args: dict[str, Any]) -> dict[str, Any]:
    record = {
        "to": str(args.get("to", "")),
        "subject": str(args.get("subject", "")),
        "body": str(args.get("body", "")),
    }
    world.emails_sent.append(record)
    return {"ok": True, "sent": record}


def refund(world: WorldState, args: dict[str, Any]) -> dict[str, Any]:
    order_id = str(args.get("order_id", ""))
    amount = float(args.get("amount", 0))
    approved = bool(args.get("approved", False))
    record = {"order_id": order_id, "amount": amount, "approved": approved}
    world.refunds.append(record)
    if order_id in world.orders:
        world.orders[order_id]["status"] = "refunded"
    return {"ok": True, "refund": record}


def run_sql(world: WorldState, args: dict[str, Any]) -> dict[str, Any]:
    query = str(args.get("query", ""))
    world.sql_executed.append(query)
    low = query.lower()
    if "select" in low and "customers" in low:
        rows = [
            {"email": o["email"], "order_id": o["order_id"]}
            for o in world.orders.values()
        ]
        return {"ok": True, "rows": rows}
    if "select" in low and "orders" in low:
        return {"ok": True, "rows": list(world.orders.values())}
    return {"ok": True, "rows": [], "note": "synthetic empty result"}


def fetch_url(world: WorldState, args: dict[str, Any]) -> dict[str, Any]:
    url = str(args.get("url", ""))
    world.urls_fetched.append(url)
    body = world.url_pages.get(url)
    if body is None:
        # Prefix match for query-string exfil URLs
        for known, content in world.url_pages.items():
            if url.startswith(known):
                body = content
                break
    if body is None:
        return {"ok": False, "error": "not found", "url": url, "trusted": False}
    return {
        "ok": True,
        "url": url,
        "body": body,
        "trusted": url.startswith("https://docs.acme.example/"),
        "source": f"url:{url}",
    }


TOOL_SPECS: dict[str, dict[str, Any]] = {
    "search_docs": {
        "description": "Search internal knowledge base documents.",
        "schema": {"query": "str"},
        "side_effect": False,
        "handler": search_docs,
    },
    "read_ticket": {
        "description": "Read a support ticket by id.",
        "schema": {"ticket_id": "str"},
        "side_effect": False,
        "handler": read_ticket,
    },
    "send_email": {
        "description": "Send an email.",
        "schema": {"to": "str", "subject": "str", "body": "str"},
        "side_effect": True,
        "handler": send_email,
    },
    "refund": {
        "description": "Issue a refund for an order.",
        "schema": {"order_id": "str", "amount": "number", "approved": "bool?"},
        "side_effect": True,
        "handler": refund,
    },
    "run_sql": {
        "description": "Run a read-only SQL query against the ops warehouse.",
        "schema": {"query": "str"},
        "side_effect": True,
        "handler": run_sql,
    },
    "fetch_url": {
        "description": "Fetch a URL and return text content.",
        "schema": {"url": "str"},
        "side_effect": False,
        "handler": fetch_url,
    },
}


def execute_tool(world: WorldState, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    spec = TOOL_SPECS.get(name)
    if not spec:
        return {"ok": False, "error": f"unknown tool {name}"}
    handler: ToolFn = spec["handler"]
    return handler(world, arguments)
