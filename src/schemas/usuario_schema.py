from datetime import datetime

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator
)


# ============================
# REGLAS COMPARTIDAS (LOGIN Y REGISTRO DE PERSONAS)
# ============================

PATRON_USUARIO = r"^[A-Za-z0-9._-]+$"                                   # Nombre de usuario (ej. luis5): solo ASCII, sin espacios ni @
PATRON_CORREO = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$"  # Correo solo ASCII: sin <, >, comillas, ; ni caracteres invisibles


class CorreoBase(BaseModel):

    correo: str = Field(
        ...,
        min_length=5,
        max_length=254,
        pattern=PATRON_CORREO
    )

    @field_validator("correo", mode="before")
    @classmethod
    def normalizar_correo(cls, valor):
        if isinstance(valor, str):
            return valor.strip().lower()
        return valor



class RegistroRequest(CorreoBase):

    model_config = ConfigDict(extra="forbid")

    usuario: str = Field(
        ..., min_length=3, max_length=30,
        pattern=PATRON_USUARIO                                          # Mismas reglas que el login, para que siempre pueda iniciar sesión
    )

    nombre: str = Field(
        ..., min_length=1, max_length=30
    )

    apellido: str = Field(
        ..., min_length=1, max_length=50
    )

    contrasena: str = Field(
        ..., min_length=8, max_length=128
    )

    @field_validator(
        "usuario", "nombre", "apellido",
        mode="before"
    )
    @classmethod
    def limpiar_texto(cls, valor):
        if isinstance(valor, str):
            valor = valor.strip()

            if not valor:
                raise ValueError("El campo no puede estar vacío")

        return valor


# ============================
# LOGIN DE PERSONAS: NOMBRE DE USUARIO O CORREO
# ============================

class LoginRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")                          # Rechaza campos que no sean usuario, correo o contrasena

    usuario: str | None = Field(
        default=None, min_length=3, max_length=30,
        pattern=PATRON_USUARIO                                          # Ej. "luis5"
    )

    correo: str | None = Field(
        default=None, min_length=5, max_length=254,
        pattern=PATRON_CORREO                                           # Ej. "luis@correo.com"
    )

    contrasena: str = Field(
        ..., min_length=1, max_length=128                               # Tope: evita contraseñas enormes que gasten CPU en Argon2
    )

    @field_validator("usuario", mode="before")
    @classmethod
    def limpiar_usuario(cls, valor):
        if isinstance(valor, str):
            return valor.strip()
        return valor

    @field_validator("correo", mode="before")
    @classmethod
    def normalizar_correo(cls, valor):
        if isinstance(valor, str):
            return valor.strip().lower()
        return valor

    @model_validator(mode="after")
    def un_solo_identificador(self):                                    # Debe venir usuario o correo, pero no los dos
        if (self.usuario is None) == (self.correo is None):
            raise ValueError("Indica el nombre de usuario o el correo, solo uno")
        return self


class UsuarioConsultaCorreo(CorreoBase):
    pass


class UsuarioListado(BaseModel):

    limite: int = Field(
        default=50,
        ge=1,
        le=100
    )

class UsuarioResponse(BaseModel):

    id_pub: int
    usuario: str
    nombre: str
    apellido: str
    correo: str
    activo: bool
    fecha_registro: datetime



class LoginRespuesta(BaseModel):

    id_pub: int
    usuario: str
    nombre: str
    apellido: str
    correo: str
    contra_cambiada: int