"""Comprobacion de solo lectura contra los modelos proporcionados por el equipo BD."""
from sqlalchemy import inspect
from .base import Base
from . import models


class EsquemaIoT2:
    def __init__(self, engine):
        self.engine = engine

    def verificar(self):
        inspector = inspect(self.engine)
        disponibles = set(inspector.get_table_names())
        for tabla in Base.metadata.sorted_tables:
            if tabla.name not in disponibles:
                raise RuntimeError(f'Falta la tabla {tabla.name}. El equipo de BD debe preparar el esquema del ZIP.')
            columnas = {c['name'] for c in inspector.get_columns(tabla.name)}
            faltantes = set(tabla.columns.keys()) - columnas
            if faltantes:
                raise RuntimeError(f'Faltan columnas en {tabla.name}: {", ".join(sorted(faltantes))}. Consulta al equipo de BD.')
            if tuple(inspector.get_pk_constraint(tabla.name)['constrained_columns']) != tuple(c.name for c in tabla.primary_key):
                raise RuntimeError(f'La clave primaria de {tabla.name} no coincide con el modelo del ZIP.')
            relaciones = {(tuple(r['constrained_columns']), r['referred_table'], tuple(r['referred_columns']),
                           r.get('options', {}).get('ondelete') or 'RESTRICT')
                          for r in inspector.get_foreign_keys(tabla.name)}
            for relacion in tabla.foreign_key_constraints:
                esperada = (tuple(c.name for c in relacion.columns),
                            relacion.referred_table.name, tuple(e.column.name for e in relacion.elements),
                            relacion.ondelete or 'RESTRICT')
                if esperada not in relaciones:
                    raise RuntimeError(f'Falta una relacion de {tabla.name}. Consulta al equipo de BD.')
