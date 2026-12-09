from pydantic import BaseModel, ConfigDict, Field, field_validator
from schemas.usuario_schema import CorreoBase, PATRON_USUARIO, RegistroRequest


class RegistroPersona(CorreoBase):
    # Datos que declara quien registra a un usuario o administrador (mismas reglas que RegistroRequest).
    # NO hay contraseña: la emite la RoT como provisional y se entrega por el módulo de correo.
    # Cualquier campo extra se rechaza.
    model_config = ConfigDict(extra='forbid')
    usuario: str = Field(..., min_length=3, max_length=30, pattern=PATRON_USUARIO)
    nombre: str = Field(..., min_length=1, max_length=30)
    apellido: str = Field(..., min_length=1, max_length=50)

    @field_validator('usuario', 'nombre', 'apellido', mode='before')
    @classmethod
    def limpiar_texto(cls, valor):
        if isinstance(valor, str):
            valor = valor.strip()
            if not valor:
                raise ValueError('El campo no puede estar vacío')
        return valor


class RegistroMaster(RegistroRequest):
    # Solo el despliegue (primer administrador máster): ahí sí se declara la contraseña.
    pass


class RegistroDispositivo(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    nombre: str = Field(min_length=1, max_length=30)
    tipo_disp: str = Field(min_length=1, max_length=30)
    # Usuario al que se asigna el dispositivo, por su id público (opcional; se puede asignar después).
    id_pub_usuario: int | None = Field(default=None, ge=1, le=4294967295)


class AsignacionDispositivo(BaseModel):
    # Asignar o quitar un dispositivo a un usuario, ambos por su id público.
    model_config = ConfigDict(extra='forbid')
    id_pub_dispositivo: int = Field(ge=1, le=4294967295)
    id_pub_usuario: int = Field(ge=1, le=4294967295)
