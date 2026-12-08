import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from routes.verificacion_frontend_routes import router as verificacion_frontend_routes


ORIGENES_CORS_DEFECTO = [
    "http://127.0.0.1:5000",
    "http://localhost:5000",
]


def cargar_origenes_cors() -> list[str]:
    origenes = [
        origen.strip().rstrip("/").lower()
        for origen in os.getenv("ORIGENES_CORS", "").split(",")
        if origen.strip() and origen.strip() != "*"
    ]
    return origenes or list(ORIGENES_CORS_DEFECTO)


def configurar_cors(app: FastAPI) -> list[str]:
    """Activa CORSMiddleware en el FastAPI central leyendo ORIGENES_CORS desde .env."""
    origenes = cargar_origenes_cors()
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origenes,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "X-App-Session-Id",
            "X-App-Origin",
            "X-Telemetry-Key",
            "X-Peticion",
            "X-Requested-With",
            "Authorization",
        ],
        expose_headers=["X-Total-Count"],
    )
    return origenes


def registrar_verificacion_frontend(app: FastAPI) -> None:
    """Registra el router /api/verificacion-frontend en el FastAPI central."""
    app.include_router(
        verificacion_frontend_routes,
        prefix="/api/verificacion-frontend",
        tags=["Verificación Frontend"],
    )
