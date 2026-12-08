"""Verificador de aplicaciones (servidor).

El login de una aplicación (AutenticacionController.iniciar) llama a verificar() automáticamente.
Solo si devuelve True se crea la sesión de la aplicación (4 horas). Al reintegrarse, el cliente
genera un código nuevo y se vuelve a verificar aquí.

Un código es válido si:
  1. tiene el formato "<emitido>.<nonce>.<firma>" (seguridad/codigo_aplicacion.py),
  2. no tiene más de 60 segundos de diferencia con la hora del servidor,
  3. la aplicación existe, está activa y su llave abre con LLAVE_MAESTRA (sello vigente),
  4. la firma HMAC coincide con la llave de esa aplicación,
  5. el nonce no se ha usado antes (Redis lo guarda una sola vez), para que no se pueda reenviar.
Cualquier otro caso devuelve False; nunca lanza excepciones.
"""
import hmac
import time

from config import config
from db.mysql.repositorio import RepositorioIdentidades
from db.redis.connection import redis_client
from db.sql import obtener_sessionmaker
from seguridad import codigo_aplicacion
from seguridad.auditoria import Auditoria


def _llave_aplicacion(id_aplicacion):
    from seguridad.confianza import Confianza
    with obtener_sessionmaker()() as db:
        entidad = RepositorioIdentidades(db).por_id('aplicacion', id_aplicacion)
        # ValueError / InvalidTag si no existe, está inactiva o su sello no coincide.
        return Confianza.llave(entidad)


def _usar_nonce(id_aplicacion, nonce):
    clave = f'{config.prefijo}codigo_aplicacion:{id_aplicacion}:{nonce}'
    return bool(redis_client.set(clave, '1', ex=codigo_aplicacion.CODIGO_TTL * 2 + 1, nx=True))


def verificar(id_aplicacion, codigo_verificacion) -> bool:
    try:
        if type(id_aplicacion) is not int or not 1 <= id_aplicacion <= 4294967295:
            return False
        emitido, nonce, firma = codigo_aplicacion.leer(codigo_verificacion)
        if abs(time.time() - emitido) > codigo_aplicacion.CODIGO_TTL:
            return False
        llave = _llave_aplicacion(id_aplicacion)
        esperada = codigo_aplicacion.firmar(llave, id_aplicacion, emitido, nonce)
        if not hmac.compare_digest(esperada, firma):
            return False
        # Se reserva al final: un código falso no gasta los nonces de la aplicación real.
        return _usar_nonce(id_aplicacion, nonce)
    except Exception:
        Auditoria.registrar('codigo_aplicacion_invalido', tipo='aplicacion',
                            id_cliente=id_aplicacion if isinstance(id_aplicacion, int) else None)
        return False
