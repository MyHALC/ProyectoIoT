from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, AwareDatetime, model_validator


class ConsultaPeriodo(BaseModel):
    # Usa el ID público; el servidor obtiene el ID privado mediante la sesión.
    model_config = ConfigDict(extra='forbid')
    id_cliente: int | None = Field(default=None, ge=1, le=4294967295)
    desde: AwareDatetime | None = None
    hasta: AwareDatetime | None = None
    limite: int = Field(default=1000, ge=1, le=1000)

    @model_validator(mode='after')
    def comprobar_periodo(self):
        if self.desde and self.hasta and self.desde >= self.hasta:
            raise ValueError('La fecha desde debe ser anterior a hasta.')
        return self


class ConsultaHistorial(ConsultaPeriodo):
    # Devuelve una página del historial, ordenada por fecha de generación.
    limite: int = Field(default=100, ge=1, le=1000)
    desplazamiento: int = Field(default=0, ge=0)


class ConsultaResumen(ConsultaPeriodo):
    campo: str = Field(min_length=1, max_length=50, description='Nombre numérico dentro de payload, por ejemplo temperatura.')


class ConsultaAlertas(ConsultaResumen):
    # Los límites se reciben al consultar; no se guardan reglas nuevas en la BD.
    minimo: float | None = Field(default=None, allow_inf_nan=False)
    maximo: float | None = Field(default=None, allow_inf_nan=False)

    @model_validator(mode='after')
    def comprobar_limites(self):
        if self.minimo is None and self.maximo is None:
            raise ValueError('Indica al menos un límite.')
        if self.minimo is not None and self.maximo is not None and self.minimo > self.maximo:
            raise ValueError('El mínimo no puede superar al máximo.')
        return self


class ConsultaConsumo(ConsultaPeriodo):
    campo: str = Field(default='consumo_kwh', min_length=1, max_length=50)
    # Intervalos suma energías; contador calcula la diferencia entre última y primera lectura.
    modo: Literal['intervalos', 'contador'] = 'intervalos'
    factor: float | None = Field(default=None, ge=0, allow_inf_nan=False,
                                description='Multiplicador opcional: consumo_kwh × factor.')
