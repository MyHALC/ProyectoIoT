from pydantic import BaseModel, ConfigDict, Field, field_validator
from schemas.usuario_schema import CorreoBase, RegistroRequest


class RegistroPersona(CorreoBase):
    # Datos que declara quien registra a un usuario o administrador (mismas reglas que RegistroRequest).
    # NO hay contraseña: la emite la RoT como provisional y se entrega por el módulo de correo.
    # Cualquier campo extra se rechaza.
    model_config = ConfigDict(extra='forbid')
    usuario: str = Field(..., min_length=3, max_length=30, pattern=r'^[A-Za-z0-9._-]+$')
    nombre: str = Field(..., min_length=1, max_length=30)
    apellido: str = Field(..., min_length=1, max_length=50)
    # Opcional: contraseña provisional que generó el panel del administrador (frontend) para
    # entregarla en persona. Si no viene, el servidor la genera y la envía por correo (como antes).
    # Solo se guarda su hash Argon2id; en el primer acceso se exige cambiarla.
    contrasena: str | None = Field(default=None, min_length=12, max_length=128)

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
    # Asignación opcional al momento del registro; se usa el ID público del usuario.
    id_pub_usuario: int | None = Field(default=None, ge=1, le=4294967295)
