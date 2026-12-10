from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


class RegistroAplicacion(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)

    nombre: str = Field(min_length=1, max_length=50)
    tipo_app: Literal['admin', 'users']
    origen_cors: str | None = Field(default=None, max_length=150)

    @field_validator('origen_cors')
    @classmethod
    def validar_origen(cls, valor):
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
