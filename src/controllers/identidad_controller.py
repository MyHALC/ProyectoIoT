from fastapi import HTTPException
from controllers.registro_controller import RegistroEntidades
from sqlalchemy.exc import IntegrityError
from config import config
from db.mysql.repositorio import RepositorioIdentidades
from db.redis.connection import redis_client
from seguridad.confianza import Confianza, Contrasenas


class IdentidadesController:
    def __init__(self, tipo='usuario'):
        self.tipo = tipo

    def registrar(self, datos, db, responsable=None):
        if self.tipo == 'administrador' and (responsable is None or responsable.tipo != 'administrador'):
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        if responsable is None:
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        # RoT: el servidor emite ids, valida el sello y envía la contraseña provisional por correo.
        return RegistroEntidades.persona(self.tipo, datos, db, responsable)

    @staticmethod
    def crear_sesion(tipo, id_pub, db):
        from seguridad.sesiones import RepositorioSesiones
        entidad = RepositorioIdentidades(db).por_id(tipo, id_pub)
        try:
            Confianza.llave(entidad)
        except ValueError:
            raise HTTPException(401, detail='La identidad no tiene confianza vigente.') from None
        return RepositorioSesiones().crear(entidad)['id_sesion']
