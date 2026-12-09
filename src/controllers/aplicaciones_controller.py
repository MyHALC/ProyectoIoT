from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError

from db.mysql.repositorio import RepositorioIdentidades
from seguridad.confianza import Confianza
from .administradores_controller import AdministradoresController


class AplicacionesController:
    def registrar(self, datos, db, responsable):
        AdministradoresController.validar_master(responsable, db)
        try:
            entidad = RepositorioIdentidades(db).crear_aplicacion(datos, responsable)
            Confianza(db).establecer(entidad, responsable)
        except IntegrityError as error:
            db.rollback()
            raise HTTPException(409, detail='El origen CORS ya está registrado.') from error
        return entidad.publica()
