from pydantic import BaseModel, ConfigDict, Field
from schemas.usuario_schema import RegistroRequest


class RegistroPersona(RegistroRequest):
    # Despliegue y herramientas usan las mismas reglas del registro del ZIP.
    pass


class RegistroDispositivo(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    nombre: str = Field(min_length=1, max_length=30)
    tipo_disp: str = Field(min_length=1, max_length=30)
