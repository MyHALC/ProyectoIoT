from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    Field,
    ConfigDict,
    field_validator
)


# ============================
# REGISTRAR APLICACION
# ============================

class AplicacionRegistroRequest(BaseModel):

    nombre: str = Field(
        ..., min_length=1, max_length=50
    )

    tipo_app: Literal["admin", "users"]

    origen_cors: str | None = Field(
        default=None,
        max_length=150
    )

    model_config = ConfigDict(
        extra="forbid"
    )

    @field_validator("nombre", mode="before")
    @classmethod
    def limpiar_nombre(cls, valor):

        if isinstance(valor, str):
            return valor.strip()

        return valor

    @field_validator("origen_cors")
    @classmethod
    def validar_origen(cls, valor):

        if valor is None:
            return None

        valor = valor.strip()

        partes = urlsplit(valor)

        if (
            partes.scheme not in ("http", "https")
            or not partes.netloc
            or partes.username is not None
            or partes.password is not None
            or partes.path
            or partes.query
            or partes.fragment
        ):
            raise ValueError(
                "Debe ser un origen HTTP(S) sin ruta, "
                "parámetros ni fragmentos"
            )

        return valor


# ============================
# RESPUESTA DE APLICACION
# ============================

class AplicacionResponse(BaseModel):

    id_pub: int
    nombre: str
    tipo_app: str
    origen_cors: str | None
    activo: bool
    fecha_registro: datetime | None

    model_config = ConfigDict(
        from_attributes=True
    )