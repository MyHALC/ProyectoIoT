from typing import Literal
from urllib.parse import urlsplit
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator


class RegistroPersona(BaseModel):
    model_config = ConfigDict(extra='forbid')
    nombre: str = Field(min_length=1, max_length=30)
    apellido: str = Field(min_length=1, max_length=50)
    usuario: str | None = Field(default=None, min_length=1, max_length=30)
    correo: str = Field(min_length=5, max_length=254, pattern=r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

    @field_validator('nombre', 'apellido', 'usuario', 'correo', mode='before')
    @classmethod
    def limpiar_datos_personales(cls, valor):
        return valor.strip() if isinstance(valor, str) else valor


class RegistroMaster(RegistroPersona):
    """Solo el despliegue: el máster elige su contraseña. Las demás altas reciben una provisional por correo."""
    contrasena: str = Field(min_length=4, max_length=128,
                            validation_alias=AliasChoices('contrasena', 'contraseña'))


class RegistroDispositivo(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    nombre: str = Field(min_length=1, max_length=30)
    tipo_disp: str = Field(min_length=1, max_length=30)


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
        if (partes.scheme not in ('http', 'https') or not partes.hostname or partes.username is not None
                or partes.password is not None or partes.path or partes.query or partes.fragment):
            raise ValueError('Debe ser un origen HTTP(S) sin ruta, parámetros ni fragmentos.')
        return valor
