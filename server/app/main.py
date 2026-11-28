"""FastAPI application factory."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse

from . import admin_ui
from .api_public import router as public_router
from .admin_api import router as admin_router
from .config import Settings
from .db import Database
from .ratelimit import RateLimiter
from .subscription_routes import router as subscription_router

logger = logging.getLogger("cfpicker")

CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "form-action 'self'"
)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.validate()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.db.init()
        for warning in settings.warnings:
            logger.warning(warning)
        yield

    app = FastAPI(
        title="Cloudflare Auto-Picker",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.db = Database(settings.db_path)
    app.state.limiter = RateLimiter()
    app.state.logger = logger

    app.include_router(public_router)
    app.include_router(subscription_router)
    app.include_router(admin_router)

    @app.get("/")
    def index() -> RedirectResponse:
        return RedirectResponse("/admin", status_code=307)

    @app.get("/admin")
    def admin_page(request: Request):
        return admin_ui.render(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        raw_version = request.headers.get("x-api-version")
        if raw_version and request.url.path.startswith("/api/"):
            try:
                version = int(raw_version)
            except ValueError:
                version = -1
            if version < settings.min_supported_version:
                return JSONResponse(
                    status_code=426,
                    content={"detail": "client version is no longer supported"},
                    headers={"Cache-Control": "no-store"},
                )
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        path = request.url.path
        if path.startswith("/admin"):
            response.headers.setdefault("Content-Security-Policy", CSP)
        if path.startswith(("/api/", "/sub/", "/admin/api")):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        fields = sorted({".".join(str(p) for p in err.get("loc", ())) for err in exc.errors()})
        return JSONResponse(
            status_code=422,
            content={"detail": "invalid request", "fields": fields[:10]},
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        logger.exception("unhandled error on %s: %s", request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"detail": "internal error"},
            headers={"Cache-Control": "no-store"},
        )

    return app


app = create_app()


def main() -> Any:  # pragma: no cover - convenience entry point
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=False)
