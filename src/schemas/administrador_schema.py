from datetime import datetime

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator
)

from schemas.usuario_schema import (                                   # Mismas reglas de correo, usuario y login que las personas usuario
    CorreoBase,
    LoginRequest,
    PATRON_USUARIO
)


class AdministradorCorreoBase(CorreoBase):                              # Antes era una copia idéntica; ahora hereda la misma validación
    pass


class AdministradorRegistroRequest(AdministradorCorreoBase):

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


class AdministradorLoginRequest(LoginRequest):                         # Login de administradores: nombre de usuario o correo + contraseña
    pass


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

class AdministradorActivoSolicitud(AdministradorActivoActualizar):
    id_pub: int = Field(ge=1, le=4294967295)


class AdministradorActivoResponse(BaseModel):

    id_pub: int
    activo: bool

# ============================
# ACTUALIZAR PERFIL
# ============================

class AdministradorPerfilActualizar(AdministradorCorreoBase):

    usuario: str = Field(
        ..., min_length=3, max_length=30,
        pattern=PATRON_USUARIO
    )

    nombre: str = Field(
        ..., min_length=1, max_length=30
    )

    apellido: str = Field(
        ..., min_length=1, max_length=50
    )

    contrasena_actual: str = Field(
        ..., min_length=1, max_length=128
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
        ..., min_length=1, max_length=128
    )

# ============================
# RESPUESTA CAMBIO DE CONTRASEÑA
# ============================

class AdministradorContrasenaResponse(BaseModel):

    mensaje: str