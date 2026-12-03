from datetime import datetime

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator
)


class AdministradorCorreoBase(BaseModel):

    correo: str = Field(
        ...,
        min_length=5,
        max_length=254,
        pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
    )

    @field_validator("correo", mode="before")
    @classmethod
    def normalizar_correo(cls, valor):
        if isinstance(valor, str):
            return valor.strip().lower()
        return valor


class AdministradorRegistroRequest(AdministradorCorreoBase):

    model_config = ConfigDict(extra="forbid")

    usuario: str = Field(
        ..., min_length=3, max_length=30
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
        "usuario", "nombre", "apellido"
    )
    @classmethod
    def limpiar_texto(cls, valor: str):
        valor = valor.strip()

        if not valor:
            raise ValueError("El campo no puede estar vacío")

        return valor


class AdministradorLoginRequest(AdministradorCorreoBase):

    contrasena: str = Field(
        ..., min_length=1
    )


class AdministradorConsultaCorreo(AdministradorCorreoBase):
    pass


class AdministradorListado(BaseModel):

    limite: int = Field(
        default=50,
        ge=1,
        le=100
    )

class AdministradorResponse(BaseModel):

    id_pub: int
    usuario: str
    nombre: str
    apellido: str
    correo: str
    activo: bool
    es_master: bool
    fecha_registro: datetime


class AdministradorLoginResponse(BaseModel):

        id_pub: int
        usuario: str
        nombre: str
        apellido: str
        correo: str
        contra_cambiada: int
        es_master: bool

# ============================
# ACTUALIZAR ESTADO ACTIVO
# ============================

class AdministradorActivoActualizar(BaseModel):

    activo: bool

    model_config = ConfigDict(
        extra="forbid"
    )


# ============================
# RESPUESTA ESTADO ACTIVO
# ============================

class AdministradorActivoResponse(BaseModel):

    id_pub: int
    activo: bool


class AdministradorActivoSolicitud(AdministradorActivoActualizar):
    id_pub: int = Field(ge=1, le=4294967295)

# ============================
# ACTUALIZAR PERFIL
# ============================

class AdministradorPerfilActualizar(AdministradorCorreoBase):

    usuario: str = Field(
        ..., min_length=3, max_length=30,
        pattern=r"^[A-Za-z0-9._-]+$"
    )

    nombre: str = Field(
        ..., min_length=1, max_length=30
    )

    apellido: str = Field(
        ..., min_length=1, max_length=50
    )

    contrasena_actual: str = Field(
        ..., min_length=1
    )

    model_config = ConfigDict(
        extra="forbid"
    )

    @field_validator(
        "usuario", "nombre", "apellido",
        mode="before"
    )
    @classmethod
    def limpiar_campos(cls, valor):

        if isinstance(valor, str):
            return valor.strip()

        return valor

# ============================
# RESPUESTA DEL PERFIL
# ============================

class AdministradorPerfilResponse(AdministradorResponse):

    contra_cambiada: int
    foto_url: str | None = None


# ============================
# CAMBIAR CONTRASEÑA PROVISIONAL
# ============================

class AdministradorContrasenaInicial(BaseModel):

    contrasena_nueva: str = Field(
        ..., min_length=12, max_length=128
    )

    model_config = ConfigDict(
        extra="forbid"
    )

# ============================
# CAMBIAR CONTRASEÑA DESDE PERFIL
# ============================

class AdministradorContrasenaPerfil(
    AdministradorContrasenaInicial
):

    contrasena_actual: str = Field(
        ..., min_length=1
    )

# ============================
# RESPUESTA CAMBIO DE CONTRASEÑA
# ============================

class AdministradorContrasenaResponse(BaseModel):

    mensaje: str
