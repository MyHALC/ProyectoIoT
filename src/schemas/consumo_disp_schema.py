from datetime import datetime
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

try:
    from schemas.peticiones import ModeloEstricto
except ImportError:
    class ModeloEstricto(BaseModel):
        model_config = ConfigDict(extra="forbid")


class ConsumoDispConsulta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id_pub_dispositivo: int | None = Field(default=None, ge=1, le=4294967295)
    solo_ultimo: bool = True
    desde: AwareDatetime | None = None
    hasta: AwareDatetime | None = None
    limite: int = Field(default=20, ge=1, le=100)
    desplazamiento: int = Field(default=0, ge=0, le=10000)

    @model_validator(mode="after")
    def validar_rango(self):
        if self.desde and self.hasta and self.desde >= self.hasta:
            raise ValueError("La fecha 'desde' debe ser anterior a 'hasta'.")
        return self


class LecturaDispositivoResponse(ModeloEstricto):
    id_registro: str
    id_pub_dispositivo: int
    nombre: str
    tipo_disp: str
    activo: bool
    fecha_generacion: datetime
    fecha_recepcion: datetime
    payload: dict[str, Any]


class ConsumoDispResponse(ModeloEstricto):
    rol: Literal["administrador", "usuario"]
    total: int
    datos: list[LecturaDispositivoResponse]
