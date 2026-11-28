"""Request/response schemas with strict limits (payload, types, ranges)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class RegisterIn(BaseModel):
    invite_code: str = Field(min_length=6, max_length=64)
    device_name: str = Field(default="", max_length=64)
    api_version: int | None = None


class RegisterOut(BaseModel):
    user_id: str
    api_token: str
    subscription_token: str
    vless_uuid: str
    subscription_url: str
    node_policy: dict[str, int]
    message: str = "account created"


class NodeIn(BaseModel):
    transport: Literal["xhttp", "ws"]
    ip: str = Field(min_length=7, max_length=45)
    port: int = Field(ge=1, le=65535)
    latency_ms: float | None = Field(default=None, ge=0, le=60000)
    colo: str | None = Field(default=None, max_length=8)
    checked_at: str | None = Field(default=None, max_length=40)


class ScanIn(BaseModel):
    api_version: int | None = None
    device_name: str = Field(default="", max_length=64)
    scanned_at: str | None = Field(default=None, max_length=40)
    # The binding limit is settings.max_payload_nodes (413); the schema limit
    # only bounds memory before validation runs.
    nodes: list[NodeIn] = Field(default_factory=list, max_length=1000)


class ScanOut(BaseModel):
    accepted: int
    rejected: int
    duplicates: int
    node_count: int
    rejected_items: list[dict[str, str]] = Field(default_factory=list)
    replayed: bool = False


class NodeOut(BaseModel):
    transport: str
    ip: str
    port: int
    latency_ms: float | None = None
    colo: str | None = None
    last_checked_at: str | None = None
    expires_at: str | None = None


class MeOut(BaseModel):
    user_id: str
    display_name: str
    vless_uuid: str
    status: str
    created_at: str
    max_nodes: int
    max_ips: int
    ip_ttl_seconds: int
    node_counts: dict[str, int]
    subscription_settings: dict


class SubscriptionSettingsIn(BaseModel):
    include_xhttp: bool = True
    include_ws: bool = True
    name_template: str = Field(default="CF-{transport}-{index}", min_length=1, max_length=80)


class InviteIn(BaseModel):
    max_uses: int = Field(default=1, ge=1, le=1000)
    ttl_hours: int = Field(default=72, ge=1, le=24 * 365)
    note: str = Field(default="", max_length=200)


class UserPatchIn(BaseModel):
    status: Literal["active", "blocked"] | None = None
    max_nodes: int | None = Field(default=None, ge=1, le=5000)
    max_ips: int | None = Field(default=None, ge=1, le=64)
    ip_ttl_seconds: int | None = Field(default=None, ge=30, le=3600)
    notes: str | None = Field(default=None, max_length=500)


class RotateIn(BaseModel):
    kind: Literal["api", "subscription", "both"] = "both"


class AdminLoginIn(BaseModel):
    token: str = Field(min_length=8, max_length=256)
