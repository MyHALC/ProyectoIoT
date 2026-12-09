"""Registro de entidades: orquesta el alta completa llamando a las piezas existentes.

Lo usan los cuatro endpoints  POST /api/admin/registro/{usuario|administrador|dispositivo|aplicacion}
(vía SesionesController) y las herramientas de línea de comandos. Quien registra siempre es un
administrador ya autenticado por el canal cifrado con sesión.

Pasos (RoT) para cualquier entidad:
 1. Permiso: administrador con confianza vigente; administradores y aplicaciones solo los registra el máster
    (validar_master: es_master = 1 y vinculado a la instalación).
 2. Emisión (seguridad.emision): ids privado y público, activo = 0, contra_cambiada = 0,
    es_master = 0. Nada de esto se acepta de la petición.
 3. Inserción en MariaDB solo de lo declarado + lo emitido (RepositorioIdentidades).
 4. Confianza.establecer: abre la llave del responsable (verifica su sello), crea la llave de identidad, la cifra
    con LLAVE_MAESTRA sellada con los datos de alta, prueba la llave en ambos sentidos y activa.
Usuarios y administradores además:
    - contraseña provisional generada por el servidor (solo se guarda su hash Argon2id);
    - justo antes del commit se llama a utils.correo.enviar_contrasena_provisional (usa servicios/correo.py).
      Si falla, se deshace todo. La respuesta NUNCA incluye la contraseña provisional.
Dispositivos y aplicaciones: sin contraseña ni correo (la aplicación se trata como un dispositivo).
"""
from cryptography.exceptions import InvalidTag
from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from config import config
from db.mysql.repositorio import RepositorioIdentidades
from db.redis.connection import redis_client
from seguridad.auditoria import Auditoria
from seguridad.confianza import Confianza, Contrasenas
from seguridad.emision import Emision
from seguridad.provisional import generar_contrasena_provisional
from utils.correo import CorreoError, enviar_contrasena_provisional

SOLO_MASTER = ('administrador', 'aplicacion')


class RegistroEntidades:
    @staticmethod
    def _exigir_permiso(tipo, db, responsable):
        if responsable is None or getattr(responsable, 'tipo', None) != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        if tipo in SOLO_MASTER:
            from controllers.administradores_controller import AdministradoresController
            AdministradoresController.validar_master(responsable, db)

    @staticmethod
    def _cerrar_con_error(db, error, detalle):
        db.rollback()
        if isinstance(error, InvalidTag):
            raise HTTPException(401, detail='La identidad del responsable no se pudo verificar.') from None
        raise HTTPException(409, detail=detalle) from error

    @staticmethod
    def persona(tipo, datos, db, responsable):
        RegistroEntidades._exigir_permiso(tipo, db, responsable)
        provisional = generar_contrasena_provisional()
        with redis_client.lock(config.prefijo + 'altas-personas', timeout=30, blocking_timeout=5):
            repo = RepositorioIdentidades(db)
            # El login busca el alias en administradores y en usuarios: no puede repetirse entre ambos.
            otro = 'usuario' if tipo == 'administrador' else 'administrador'
            for alias in (datos.correo, datos.usuario):
                if alias and (repo.buscar_persona(tipo, alias) or repo.buscar_persona(otro, alias)):
                    campo = 'correo' if alias == datos.correo else 'nombre de usuario'
                    raise HTTPException(409, detail=f'El {campo} "{alias}" ya pertenece a otra cuenta.')
            try:
                emitidos = Emision(db).persona(tipo, datos)
                cuenta = repo.crear_persona(tipo, datos, Contrasenas.guardar(provisional), emitidos)
                Confianza(db).establecer(
                    cuenta, responsable,
                    antes_de_confirmar=lambda: enviar_contrasena_provisional(
                        cuenta.correo, cuenta.info.nombre, provisional, usuario=cuenta.fila.usuario, tipo=tipo))
            except CorreoError:
                db.rollback()
                Auditoria.registrar('registro_sin_correo', tipo=tipo, responsable=responsable.id_pub)
                raise HTTPException(502, detail='No se pudo enviar el correo con la contraseña provisional; la cuenta no se creó.') from None
            except (ValueError, IntegrityError, InvalidTag) as error:
                RegistroEntidades._cerrar_con_error(
                    db, error, str(error) if isinstance(error, ValueError) else 'No se pudo registrar: revisa el correo y el nombre de usuario.')
        Auditoria.registrar('entidad_registrada', tipo=tipo, id_cliente=cuenta.id_pub, responsable=responsable.id_pub)
        return {**cuenta.publica(), 'mensaje': 'Cuenta creada. La contraseña provisional se envió por correo.'}

    @staticmethod
    def dispositivo(datos, db, responsable):
        RegistroEntidades._exigir_permiso('dispositivo', db, responsable)
        try:
            entidad = RepositorioIdentidades(db).crear_dispositivo(datos, responsable, Emision(db).dispositivo())
            Confianza(db).establecer(entidad, responsable)
        except (ValueError, IntegrityError, InvalidTag) as error:
            RegistroEntidades._cerrar_con_error(
                db, error, str(error) if isinstance(error, ValueError) else 'No se pudo registrar el dispositivo.')
        Auditoria.registrar('entidad_registrada', tipo='dispositivo', id_cliente=entidad.id_pub, responsable=responsable.id_pub)
        return {**entidad.publica(), 'id_pub_usuario': datos.id_pub_usuario}

    @staticmethod
    def aplicacion(datos, db, responsable):
        RegistroEntidades._exigir_permiso('aplicacion', db, responsable)
        try:
            entidad = RepositorioIdentidades(db).crear_aplicacion(datos, responsable, Emision(db).aplicacion())
            Confianza(db).establecer(entidad, responsable)
        except (ValueError, IntegrityError, InvalidTag) as error:
            RegistroEntidades._cerrar_con_error(
                db, error, str(error) if isinstance(error, ValueError) else 'No se pudo registrar la aplicación.')
        Auditoria.registrar('entidad_registrada', tipo='aplicacion', id_cliente=entidad.id_pub, responsable=responsable.id_pub)
        return entidad.publica()
