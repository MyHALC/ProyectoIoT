"""Registro de entidades: orquesta el alta completa llamando a las piezas existentes.

Personas (usuario / administrador), en este orden:
 1. El responsable ya llegó autenticado por el canal cifrado con sesión (SesionesController); el
    máster-solo para administradores lo valida AdministradoresController.registrar antes de llamar aquí.
 2. Emisión de la RoT: ids, usuario, activo, contra_cambiada, es_master (seguridad.emision).
 3. Contraseña provisional generada por el servidor; solo se guarda su hash Argon2id.
 4. Confianza.establecer: abre la llave del responsable (verifica su sello), crea la llave de identidad,
    la cifra con LLAVE_MAESTRA sellada con los datos de alta, prueba la llave en ambos sentidos y activa.
 5. Justo antes del commit se envía el correo con la provisional. Si falla, todo se deshace.
La respuesta NUNCA incluye la contraseña provisional: solo llega al correo de la persona.
Dispositivos: mismos pasos 2 y 4, sin contraseña ni correo.
"""
from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from config import config
from db.mysql.repositorio import RepositorioIdentidades
from db.redis.connection import redis_client
from seguridad.auditoria import Auditoria
from seguridad.confianza import Confianza, Contrasenas
from seguridad.emision import Emision
from seguridad.provisional import generar_contrasena_provisional
from utils.email import CorreoError, enviar_contrasena_provisional


class RegistroEntidades:
    @staticmethod
    def persona(tipo, datos, db, responsable):
        if responsable is None or responsable.tipo != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        provisional = generar_contrasena_provisional()
        with redis_client.lock(config.prefijo + 'altas-personas', timeout=30, blocking_timeout=5):
            try:
                emitidos = Emision(db).persona(tipo, datos)
                cuenta = RepositorioIdentidades(db).crear_persona(tipo, datos, Contrasenas.guardar(provisional), emitidos)
                Confianza(db).establecer(
                    cuenta, responsable,
                    antes_de_confirmar=lambda: enviar_contrasena_provisional(cuenta.correo, cuenta.info.nombre, provisional))
            except CorreoError:
                db.rollback()
                Auditoria.registrar('registro_sin_correo', tipo=tipo, responsable=responsable.id_pub)
                raise HTTPException(502, detail='No se pudo enviar el correo con la contraseña provisional; la cuenta no se creó.') from None
            except (ValueError, IntegrityError) as error:
                db.rollback()
                raise HTTPException(409, detail='No se pudo registrar: revisa el correo y el nombre de usuario.') from error
        Auditoria.registrar('entidad_registrada', tipo=tipo, id_cliente=cuenta.id_pub, responsable=responsable.id_pub)
        return {**cuenta.publica(), 'mensaje': 'Cuenta creada. La contraseña provisional se envió por correo.'}

    @staticmethod
    def aplicacion(datos, db, responsable):
        """Alta de una aplicación: solo el máster. Mismos pasos que un dispositivo (emisión + confianza).
        La llave de la aplicación queda en el almacén local de aplicaciones (privado_aplicaciones_iot2):
        ese id_pub + llave son los datos con los que la aplicación inicia sesión."""
        if responsable is None or responsable.tipo != 'administrador' or not responsable.fila.es_master:
            raise HTTPException(403, detail='Solo el administrador máster puede registrar aplicaciones.')
        try:
            entidad = RepositorioIdentidades(db).crear_aplicacion(datos, responsable, Emision(db).aplicacion())
            Confianza(db).establecer(entidad, responsable)
        except (ValueError, IntegrityError) as error:
            db.rollback()
            raise HTTPException(409, detail='No se pudo registrar la aplicación: revisa el origen CORS.') from error
        Auditoria.registrar('entidad_registrada', tipo='aplicacion', id_cliente=entidad.id_pub,
                            responsable=responsable.id_pub)
        return entidad.publica()

    @staticmethod
    def dispositivo(datos, db, responsable):
        if responsable is None or responsable.tipo != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        try:
            entidad = RepositorioIdentidades(db).crear_dispositivo(datos, responsable, Emision(db).dispositivo())
            Confianza(db).establecer(entidad, responsable)
        except (ValueError, IntegrityError) as error:
            db.rollback()
            raise HTTPException(409, detail='No se pudo registrar el dispositivo.') from error
        Auditoria.registrar('entidad_registrada', tipo='dispositivo', id_cliente=entidad.id_pub, responsable=responsable.id_pub)
        return entidad.publica()
