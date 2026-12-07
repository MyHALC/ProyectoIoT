from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from seguridad.cifrado import config
from db.mysql.repositorio import RepositorioIdentidades
from db.redis.connection import redis_client
from seguridad.confianza import Confianza, Contrasenas


class IdentidadesController:
    def __init__(self, tipo='usuario'):
        self.tipo = tipo

    def registrar(self, datos, db, responsable=None):
        # Conserva el punto de entrada y delega el alta en los métodos del ZIP.
        from .usuarios_controller import UsuariosController
        from .administradores_controller import AdministradoresController
        if self.tipo == 'usuario':
            return UsuariosController().registrar(datos, db, responsable)
        if self.tipo == 'administrador' and responsable is not None:
            return AdministradoresController().registrar(datos, db, responsable)
        raise HTTPException(403, detail='Se requiere un administrador autorizado.')

    @staticmethod
    def crear_sesion(tipo, id_pub, db):
        from seguridad.sesiones import RepositorioSesiones
        entidad = RepositorioIdentidades(db).por_id(tipo, id_pub)
        try:
            Confianza.llave(entidad)
        except ValueError:
            raise HTTPException(401, detail='La identidad no tiene confianza vigente.') from None
        return RepositorioSesiones().crear(entidad)['id_sesion']
