from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


# ASIGNAR (o quitar) UN DISPOSITIVO A UNA CUENTA

class AsignacionDispositivo(BaseModel):
    model_config = ConfigDict(extra='forbid')

    # Dispositivo: debe coincidir con el {id_pub} de la ruta.
    id_pub: int = Field(..., ge=1, le=4294967295)
    tipo_cuenta: Literal['usuario', 'administrador']
    id_pub_cuenta: int = Field(..., ge=1, le=4294967295)
    # True asigna (o reactiva); False quita la asignación.
    activo: bool = True


# CONSULTAR LAS ASIGNACIONES DE UN DISPOSITIVO

class ConsultaAsignaciones(BaseModel):
    model_config = ConfigDict(extra='forbid')

    id_pub: int = Field(..., ge=1, le=4294967295)
