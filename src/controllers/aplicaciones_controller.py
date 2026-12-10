from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError

from db.mysql.repositorio import RepositorioIdentidades
from seguridad.confianza import Confianza
from .administradores_controller import AdministradoresController


class AplicacionesController:
    def registrar(self, datos, db, responsable):
        from controllers.registro_controller import RegistroEntidades
        from schemas.aplicacion_schema import RegistroAplicacion
        registro = datos if isinstance(datos, RegistroAplicacion) else RegistroAplicacion.model_validate(datos)
        return RegistroEntidades.aplicacion(registro, db, responsable)
