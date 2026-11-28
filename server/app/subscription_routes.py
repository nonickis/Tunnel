"""Personal subscription endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlite3 import Connection

from . import repositories as repo
from .auth import subscription_user
from .db import get_db
from .ratelimit import enforce
from .subscription import build_subscription, encode_subscription, specs


router = APIRouter()


@router.get("/sub/{token}")
def subscription_plain(
    token: str,
    request: Request,
    conn: Connection = Depends(get_db),
) -> Response:
    settings = request.app.state.settings
    enforce(request, "sub", settings.sub_limit, settings.sub_window)
    user = subscription_user(request, token, conn)
    repo.expire_nodes(conn, user["id"])
    nodes = repo.list_nodes(conn, user["id"])
    sub_settings = repo.get_subscription_settings(conn, user["id"])
    uris, used = build_subscription(user, nodes, sub_settings, settings)
    body = encode_subscription(uris)
    headers = {
        "Cache-Control": "no-store",
        "Content-Type": "text/plain; charset=utf-8",
        "X-Picker-Nodes": str(len(used)),
        "X-Picker-Api-Version": str(settings.api_version),
        "Profile-Update-Interval": "12",
    }
    return Response(content=body, headers=headers)


@router.get("/sub/{token}/json")
def subscription_json(
    token: str,
    request: Request,
    conn: Connection = Depends(get_db),
) -> dict:
    settings = request.app.state.settings
    enforce(request, "sub", settings.sub_limit, settings.sub_window)
    user = subscription_user(request, token, conn)
    repo.expire_nodes(conn, user["id"])
    nodes = repo.list_nodes(conn, user["id"])
    sub_settings = repo.get_subscription_settings(conn, user["id"])
    _, used = build_subscription(user, nodes, sub_settings, settings)
    return {
        "user_id": user["id"],
        "api_version": settings.api_version,
        "updated_at": repo.utcnow(),
        "node_count": len(used),
        "nodes": used,
        "transports": {
            name: {"port": spec.port, "sni": spec.sni, "alpn": list(spec.alpn)}
            for name, spec in specs(settings).items()
        },
        "note": "empty_pool" if not used else "ok",
    }
