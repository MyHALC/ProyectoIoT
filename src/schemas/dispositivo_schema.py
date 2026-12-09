from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator
)


# ============================
# REGISTRAR DISPOSITIVO
# ============================

class DispositivoRegistroRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    id_pub_administrador: int = Field(
        ...,
        ge=1,
        le=4294967295
    )

    nombre: str = Field(
        ...,
        min_length=1,
        max_length=30
    )

    tipo_disp: str = Field(
        ...,
        min_length=1,
        max_length=30
    )

    @field_validator("nombre", "tipo_disp")
    @classmethod
    def limpiar_texto(cls, valor: str):

        valor = valor.strip()

        if not valor:
            raise ValueError(
                "El campo no puede estar vacío"
            )

        return valor


# ============================
# CONSULTAR POR ID PÚBLICO
# ============================

class DispositivoConsultaID(BaseModel):

    id_pub: int = Field(
        ...,
        ge=1,
        le=4294967295
    )


# ============================
# CONSULTAR POR ADMINISTRADOR
# ============================

class DispositivoConsultaAdministrador(BaseModel):

    id_pub_administrador: int = Field(
        ...,
        ge=1,
        le=4294967295
    )


# ============================
# LISTADO
# ============================

class DispositivoListado(BaseModel):

    limite: int = Field(
        default=50,
        ge=1,
        le=100
    )


# ============================
# RESPUESTA DE DISPOSITIVO
# ============================

class DispositivoResponse(BaseModel):

    id_pub: int
    nombre: str
    tipo_disp: str
    activo: bool


# ============================
# RESPUESTA DE REGISTRO
# ============================

class DispositivoRegistroResponse(DispositivoResponse):

    id_pub_administrador: int

class DispositivoActualizar(BaseModel):
    # Solo modifica la información del dispositivo; no cambia su identidad ni su llave.
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    nombre: str | None = Field(default=None, min_length=1, max_length=30)
    tipo_disp: str | None = Field(default=None, min_length=1, max_length=30)

    @model_validator(mode='after')
    def comprobar_cambio(self):
        if self.nombre is None and self.tipo_disp is None:
            raise ValueError('Indica el nombre o el tipo del dispositivo.')
        return self


class DispositivoConsultaPaginada(BaseModel):
    # Los filtros son opcionales; todas las páginas usan el mismo endpoint.
    model_config = ConfigDict(extra='forbid')
    id_pub: int | None = Field(default=None, ge=1, le=4294967295)
    id_pub_administrador: int | None = Field(default=None, ge=1, le=4294967295)
    limite: int = Field(default=50, ge=1, le=100)
    cantidad_a_omitir: int = Field(default=0, ge=0,
                                  description="Cantidad de dispositivos que se omiten antes de esta página.")
    incluir_ultima_lectura: bool = False
