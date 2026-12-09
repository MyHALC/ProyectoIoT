from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _validar_origen(valor):
    if valor is None:
        return None
    partes = urlsplit(valor)
    try:
        partes.port
    except ValueError:
        raise ValueError('Puerto inválido.') from None
    if (partes.scheme not in ('http', 'https') or not partes.hostname or
            partes.username is not None or partes.password is not None or
            partes.path or partes.query or partes.fragment):
        raise ValueError('Debe ser un origen HTTP(S) sin ruta, parámetros ni fragmentos.')
    return valor


class RegistroAplicacion(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)

    nombre: str = Field(min_length=1, max_length=50)
    tipo_app: Literal['admin', 'users']
    origen_cors: str | None = Field(default=None, max_length=150)

    @field_validator('origen_cors')
    @classmethod
    def validar_origen(cls, valor):
        return _validar_origen(valor)


# Nombres que usa el controlador de aplicaciones (alta, consulta, actualización y estado).
AplicacionRegistroRequest = RegistroAplicacion


class AplicacionActualizarRequest(BaseModel):
    # Solo se cambian los campos enviados; origen_cors = null lo borra.
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)

    nombre: str | None = Field(default=None, min_length=1, max_length=50)
    origen_cors: str | None = Field(default=None, max_length=150)

    @field_validator('nombre')
    @classmethod
    def nombre_no_nulo(cls, valor):
        if valor is None:
            raise ValueError('El nombre no puede ser nulo.')
        return valor

    @field_validator('origen_cors')
    @classmethod
    def validar_origen(cls, valor):
        return _validar_origen(valor)


class AplicacionActivoActualizar(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)

    activo: bool


class AplicacionResponse(BaseModel):
    id_pub: int
    nombre: str
    tipo_app: str
    origen_cors: str | None = None
    activo: bool
    fecha_registro: datetime | None = None


class AplicacionActivoResponse(BaseModel):
    id_pub: int
    activo: bool
