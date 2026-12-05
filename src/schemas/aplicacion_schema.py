from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit
from pydantic import model_validator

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


# ============================
# ACTUALIZAR APLICACION
# ============================

class AplicacionActualizarRequest(BaseModel):

    nombre: str | None = Field(
        default=None,
        min_length=1,
        max_length=50
    )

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
            or not partes.hostname
            or partes.username is not None
            or partes.password is not None
            or partes.path
            or partes.query
            or partes.fragment
        ):
            raise ValueError(
                "Debe ser un origen HTTP(S) válido "
                "sin ruta, parámetros ni fragmentos"
            )

        try:
            puerto = partes.port
        except ValueError:
            raise ValueError(
                "El puerto del origen CORS no es válido"
            )

        # Evitar orígenes con puerto o host inválidos.
        if puerto is not None and not (1 <= puerto <= 65535):
            raise ValueError("Puerto inválido")

        return valor

    @model_validator(mode="after")
    def validar_actualizacion(self):

        if not self.model_fields_set:
            raise ValueError(
                "Debes proporcionar al menos un campo"
            )

        if "nombre" in self.model_fields_set:
            if self.nombre is None:
                raise ValueError(
                    "El nombre no puede ser nulo"
                )

        return self


# ============================
# ACTUALIZAR ESTADO ACTIVO
# ============================

class AplicacionActivoActualizar(BaseModel):

    activo: bool

    model_config = ConfigDict(
        extra="forbid"
    )


# ============================
# RESPUESTA DE ESTADO
# ============================

class AplicacionActivoResponse(BaseModel):

    id_pub: int
    activo: bool