import base64
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from seguridad.criptografia import normalizar_operacion


PATRON_ID_SES_APP = r"^[0-9a-f]{32}$"
PATRON_CORREO = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
PATRON_B64URL = r"^[A-Za-z0-9_-]+$"
PATRON_OPERACION = r"^(GET|POST|PUT|PATCH|DELETE) /[A-Za-z0-9._/{}-]*$"


def _decodificar_b64url(valor: str) -> bytes:
    if not valor or not re.match(PATRON_B64URL, valor):
        raise ValueError("PL_c contiene caracteres Base64 URL-safe inválidos")
    return base64.urlsafe_b64decode(valor + "=" * (-len(valor) % 4))


class VerificacionFrontendRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    Id_c: str | int = Field(..., description="Correo o id_pub numérico del cliente")
    PL_c: str = Field(..., min_length=10, max_length=8192, description="Mensaje cifrado s1.<iv>.<ct>")
    sal: str = Field(..., min_length=8, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    codigo: str = Field(..., min_length=64, max_length=64)
    operacion: str = Field(..., min_length=5, max_length=160)
    tipo_app_esperado: Literal["users", "admin"]
    ID_ses_app: str | None = Field(default=None)

    @field_validator("Id_c")
    @classmethod
    def validar_id_c(cls, valor):
        texto = str(valor).strip().lower()
        if texto.isdigit():
            if not 1 <= int(texto) <= 4294967295:
                raise ValueError("El id_pub debe estar entre 1 y 4294967295")
            return texto
        if not re.match(PATRON_CORREO, texto) or len(texto) > 254:
            raise ValueError("Id_c debe ser un correo válido o un id_pub numérico")
        return texto

    @field_validator("PL_c")
    @classmethod
    def validar_estructura_mensaje(cls, valor: str) -> str:
        valor = valor.strip()
        partes = valor.split(".")
        if len(partes) != 3 or partes[0] != "s1":
            raise ValueError("PL_c debe tener el formato s1.<iv>.<ct>")

        try:
            nonce = _decodificar_b64url(partes[1])
            texto_cifrado = _decodificar_b64url(partes[2])
        except Exception as exc:
            raise ValueError("PL_c contiene Base64 URL-safe inválido") from exc

        if len(nonce) != 12 or not 17 <= len(texto_cifrado) <= 4096:
            raise ValueError("IV debe medir 12 bytes y PL_c entre 17 y 4096 bytes")

        return valor

    @field_validator("operacion")
    @classmethod
    def validar_operacion(cls, valor: str) -> str:
        op = normalizar_operacion(valor)
        if not re.match(PATRON_OPERACION, op):
            raise ValueError("operacion debe seguir el formato '<METODO> /ruta'")
        return op

    @field_validator("codigo")
    @classmethod
    def validar_codigo_hex(cls, valor: str) -> str:
        valor = valor.strip().lower()
        if not re.match(r"^[0-9a-f]{64}$", valor):
            raise ValueError("codigo debe ser HMAC-SHA256 en hexadecimal (64 caracteres)")
        return valor

    @field_validator("ID_ses_app")
    @classmethod
    def validar_id_ses_app(cls, valor):
        if valor is None:
            return None
        valor = valor.strip().lower()
        if not re.match(PATRON_ID_SES_APP, valor):
            raise ValueError("ID_ses_app debe ser hexadecimal de 32 caracteres")
        return valor


class SesionAppPublica(BaseModel):

    APP: int
    tipo_app: Literal["users", "admin"]
    nombre_app: str
    origen_cors: str
    segundos_restantes: int


class VerificacionFrontendResponse(BaseModel):

    mensaje: str
    valido: bool
    Id_c: str
    operacion: str
    sesion_app: SesionAppPublica
