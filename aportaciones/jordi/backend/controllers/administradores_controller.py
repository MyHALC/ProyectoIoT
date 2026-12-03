from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from config import config
from db.mysql.models import Administrador, Correo, Contrasena, Instalacion
from db.mysql.repositorio import RepositorioIdentidades
from db.redis.connection import redis_client
from seguridad.confianza import Confianza, Contrasenas
from seguridad.almacen_llaves import AlmacenLlaves
from seguridad.protocolo import Protocolo
from .usuarios_controller import UsuariosController


class AdministradoresController(UsuariosController):
    tipo = 'administrador'

    @staticmethod
    def validar_master(entidad, db):
        if entidad.tipo != 'administrador':
            raise HTTPException(403, detail='Se requiere el administrador master.')
        Confianza.llave(entidad)
        instalacion = db.get(Instalacion, 1)
        if (not entidad.fila.es_master or instalacion is None or
                instalacion.id_priv_admin_master != entidad.id_priv):
            raise HTTPException(403, detail='Se requiere el administrador master de esta instalacion.')
        return entidad

    def registrar(self, datos, db, responsable=None):
        if responsable is None:
            raise HTTPException(403, detail='El master se crea mediante el despliegue local.')
        self.validar_master(responsable, db)
        return super().registrar(datos, db, responsable)

    def listar_administradores(self, datos, db, responsable):
        if responsable.tipo != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador.')
        return [e.publica() for e in RepositorioIdentidades(db).listar(self.tipo)][:datos.limite]

    @staticmethod
    def consultar_perfil(entidad):
        return {**entidad.publica(), 'foto_url': None}

    def cambiar_estado_administrador(self, id_pub, datos, db, responsable):
        self.validar_master(responsable, db)
        destino = RepositorioIdentidades(db).por_id(self.tipo, id_pub)
        if destino is None:
            raise HTTPException(404, detail='Administrador no encontrado.')
        if destino.fila.es_master and not datos.activo:
            raise HTTPException(403, detail='No se puede desactivar al administrador master.')
        destino.fila.activo = int(datos.activo)
        db.commit()
        if not datos.activo:
            Confianza.invalidar(destino)
        return {'id_pub': destino.id_pub, 'activo': bool(destino.fila.activo)}

    def actualizar_perfil(self, datos, db, entidad):
        if not Contrasenas.comprobar(datos.contrasena_actual, entidad.seguridad.contrasena):
            raise HTTPException(401, detail='La contrasena actual es incorrecta.')
        with redis_client.lock(config.prefijo + 'altas-personas', timeout=30, blocking_timeout=5):
            try:
                ocupado = db.scalar(select(Administrador.id_priv).where(
                    Administrador.usuario == datos.usuario, Administrador.id_priv != entidad.id_priv))
                correo = db.scalar(select(Correo).where(Correo.id_priv_admin == entidad.id_priv))
                otro = db.scalar(select(Correo.id_priv).where(Correo.correo == datos.correo, Correo.id_priv != correo.id_priv))
                if ocupado is not None or otro is not None:
                    raise HTTPException(409, detail='El usuario o correo ya esta registrado.')
                repo = RepositorioIdentidades(db)
                for alias in (datos.usuario, datos.correo):
                    encontrada = repo.buscar_persona(self.tipo, alias)
                    if encontrada and encontrada.id_priv != entidad.id_priv:
                        raise HTTPException(409, detail='El alias pertenece a otra cuenta.')
                identidad = {'id_cliente': entidad.id_pub, 'llave': Protocolo.base64(Confianza.llave(entidad))}
                with AlmacenLlaves(self.tipo).actualizar_aliases(entidad.alias(), {datos.usuario, datos.correo}, identidad):
                    entidad.fila.usuario = datos.usuario
                    entidad.info.nombre, entidad.info.apellido = datos.nombre, datos.apellido
                    correo.correo = datos.correo
                    db.commit()
                return self.consultar_perfil(repo.por_id(self.tipo, entidad.id_pub))
            except (HTTPException, IntegrityError, SQLAlchemyError):
                db.rollback()
                raise

    def cambiar_contrasena(self, contrasena_nueva, db, entidad, *, provisional, contrasena_actual=None):
        credenciales = db.scalar(select(Contrasena).where(Contrasena.id_priv_admin == entidad.id_priv).with_for_update())
        if provisional and credenciales.contra_cambiada != 0:
            raise HTTPException(409, detail='La contrasena provisional ya fue cambiada.')
        if not provisional:
            if credenciales.contra_cambiada != 1:
                raise HTTPException(409, detail='Primero cambia la contrasena provisional.')
            if not Contrasenas.comprobar(contrasena_actual, credenciales.contrasena):
                raise HTTPException(401, detail='La contrasena actual es incorrecta.')
        if Contrasenas.comprobar(contrasena_nueva, credenciales.contrasena):
            raise HTTPException(400, detail='La contrasena nueva debe ser diferente.')
        credenciales.contrasena = Contrasenas.guardar(contrasena_nueva)
        credenciales.contra_cambiada = 1
        db.commit()
        return {'mensaje': 'Contrasena actualizada correctamente.'}
