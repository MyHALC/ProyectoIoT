from datetime import datetime

from pydantic import (
    BaseModel,
    ConfigDict
)


# ============================
# ACTUALIZAR INSTALACIÓN
# ============================

class InstalacionActualizar(BaseModel):

    instalacion_asegurada: bool

    model_config = ConfigDict(
        extra="forbid"
    )


# ============================
# RESPUESTA INSTALACIÓN
# ============================

class InstalacionResponse(BaseModel):

    id_install: int
    instalacion_asegurada: bool
    fecha_actualizacion: datetime | None

    model_config = ConfigDict(
        from_attributes=True
    )