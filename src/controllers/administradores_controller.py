from cryptography.exceptions import InvalidTag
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
from servicios.fotos import Fotos
from .usuarios_controller import UsuariosController
from .registro_controller import RegistroEntidades


class AdministradoresController(UsuariosController):
    tipo = 'administrador'

    @staticmethod
    def validar_administrador_activo(session_id, db):
        # Reutiliza Redis y la identidad SQL para las consultas GET del ZIP.
        from seguridad.sesiones import RepositorioSesiones
        repo = RepositorioSesiones()
        sesion = repo.obtener(session_id) if session_id else None
        if sesion is None:
            raise HTTPException(401, detail='Sesión inválida o vencida.')
        if sesion['tipo_cuenta'] != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador.')
        entidad = RepositorioIdentidades(db).por_id('administrador', sesion['id_pub'])
        try:
            Confianza.llave(entidad)
            repo.comprobar_identidad(session_id, entidad)
        except (ValueError, InvalidTag):
            raise HTTPException(401, detail='La identidad no tiene confianza vigente.') from None
        return entidad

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
        # Alta con la RoT: solo el máster registra administradores (validar_master dentro de RegistroEntidades);
        # ids emitidos por el servidor, llave sellada y contraseña provisional enviada por correo.
        return RegistroEntidades.persona('administrador', datos, db, responsable)

    def listar_administradores(self, datos, db, responsable):
        if responsable.tipo != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador.')
        return [e.publica() for e in RepositorioIdentidades(db).listar(self.tipo)][:datos.limite]

    @staticmethod
    def consultar_perfil(entidad):
        return {**entidad.publica(), 'foto': Fotos.version(entidad)}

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
                # La llave se abre con el estado ANTERIOR: usuario, correo, nombre y apellido están sellados.
                llave = Confianza.llave(entidad)
                identidad = {'id_cliente': entidad.id_pub, 'llave': Protocolo.base64(llave)}
                with AlmacenLlaves(self.tipo).actualizar_aliases(entidad.alias(), {datos.usuario, datos.correo}, identidad):
                    entidad.fila.usuario = datos.usuario
                    entidad.info.nombre, entidad.info.apellido = datos.nombre, datos.apellido
                    correo.correo = datos.correo
                    db.flush()
                    # Re-sella la MISMA llave con los datos nuevos, en la misma transacción.
                    Confianza(db).resellar(entidad, llave)
                    db.commit()
                return self.consultar_perfil(repo.por_id(self.tipo, entidad.id_pub))
            except InvalidTag:
                db.rollback()
                raise HTTPException(401, detail='La identidad no se pudo verificar.') from None
            except (HTTPException, IntegrityError, SQLAlchemyError):
                db.rollback()
                raise

    # cambiar_contrasena se hereda de UsuariosController (delega en ContrasenasController para ambos tipos).
