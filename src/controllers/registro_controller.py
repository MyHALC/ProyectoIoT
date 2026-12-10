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
    - justo antes del commit se llama a utils.correo.enviar_contrasena_provisional (módulo de otro equipo).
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
from servicios.correo import Correo

class CorreoError(Exception):
    pass

def enviar_contrasena_provisional(destinatario, nombre, provisional, cuenta):
    enviado = Correo.enviar_bienvenida(
        destinatario, nombre, cuenta.fila.usuario, provisional, cuenta.tipo
    )
    if not enviado:
        raise CorreoError("No se pudo enviar el correo de bienvenida.")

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
        # Contraseña provisional: la que entregó el administrador desde el panel, o una del servidor.
        entregada_por_admin = datos.contrasena is not None
        provisional = datos.contrasena if entregada_por_admin else generar_contrasena_provisional()
        envio = {'ok': False}

        def avisar_por_correo(cuenta):
            # Sin contraseña del panel, el correo es obligatorio (si falla, no se crea la cuenta).
            # Con contraseña del panel, el administrador ya la tiene: el correo es solo un aviso extra.
            try:
                enviar_contrasena_provisional(cuenta.correo, cuenta.info.nombre, provisional, cuenta)
                envio['ok'] = True
            except CorreoError:
                if not entregada_por_admin:
                    raise

        with redis_client.lock(config.prefijo + 'altas-personas', timeout=30, blocking_timeout=5):
            try:
                repo = RepositorioIdentidades(db)
                otro_tipo = 'administrador' if tipo == 'usuario' else 'usuario'
                for alias in (datos.correo, datos.usuario):
                    if repo.buscar_persona(tipo, alias) or repo.buscar_persona(otro_tipo, alias):
                        raise ValueError('El correo o nombre de usuario ya pertenece a otra cuenta.')
                emitidos = Emision(db).persona(tipo, datos)
                cuenta = repo.crear_persona(tipo, datos, Contrasenas.guardar(provisional), emitidos)
                Confianza(db).establecer(
                    cuenta, responsable,
                    antes_de_confirmar=lambda: avisar_por_correo(cuenta))
            except CorreoError:
                db.rollback()
                Auditoria.registrar('registro_sin_correo', tipo=tipo, responsable=responsable.id_pub)
                raise HTTPException(502, detail='No se pudo enviar el correo con la contraseña provisional; la cuenta no se creó.') from None
            except (ValueError, IntegrityError, InvalidTag) as error:
                RegistroEntidades._cerrar_con_error(
                    db, error, str(error) if isinstance(error, ValueError) else 'No se pudo registrar: revisa el correo y el nombre de usuario.')
        Auditoria.registrar('entidad_registrada', tipo=tipo, id_cliente=cuenta.id_pub, responsable=responsable.id_pub)
        if envio['ok']:
            mensaje = 'Cuenta creada. La contraseña provisional se envió por correo.'
        else:
            mensaje = 'Cuenta creada. Entrega la contraseña provisional al titular (no se envió correo).'
        return {**cuenta.publica(), 'correo_enviado': envio['ok'], 'mensaje': mensaje}

    @staticmethod
    def dispositivo(datos, db, responsable):
        RegistroEntidades._exigir_permiso('dispositivo', db, responsable)
        try:
            entidad = RepositorioIdentidades(db).crear_dispositivo(datos, responsable, Emision(db).dispositivo())
            Confianza(db).establecer(entidad, responsable)
        except (ValueError, IntegrityError, InvalidTag) as error:
            RegistroEntidades._cerrar_con_error(db, error, 'No se pudo registrar el dispositivo.')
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
