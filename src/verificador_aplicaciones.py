import hmac
import time

from cryptography.exceptions import InvalidTag

from config import config
from db.mysql.repositorio import RepositorioIdentidades
from db.redis.connection import redis_client
from db.sql import obtener_sessionmaker
from seguridad import codigo_aplicacion
from seguridad.auditoria import Auditoria
from seguridad.confianza import Confianza


def _llave_aplicacion(id_aplicacion):
    with obtener_sessionmaker()() as db:
        entidad = RepositorioIdentidades(db).por_id('aplicacion', id_aplicacion)
        return Confianza.llave(entidad)


def _usar_nonce(id_aplicacion, nonce):
    clave = f'{config.prefijo}codigo_aplicacion:{id_aplicacion}:{nonce}'
    return bool(redis_client.set(clave, '1', ex=codigo_aplicacion.CODIGO_TTL * 2 + 1, nx=True))


def verificar(id_aplicacion, codigo_verificacion):
    if type(id_aplicacion) is not int or not 1 <= id_aplicacion <= 4294967295:
        return False
    try:
        emitido, nonce, firma = codigo_aplicacion.leer(codigo_verificacion)
        if abs(time.time() - emitido) > codigo_aplicacion.CODIGO_TTL:
            raise ValueError('Código vencido.')
        llave = _llave_aplicacion(id_aplicacion)
        esperada = codigo_aplicacion.firmar(llave, id_aplicacion, emitido, nonce)
        if not hmac.compare_digest(esperada, firma):
            raise ValueError('Firma inválida.')
    except (ValueError, TypeError, KeyError, InvalidTag):
        Auditoria.registrar('codigo_aplicacion_invalido', tipo='aplicacion', id_cliente=id_aplicacion)
        return False
    if not _usar_nonce(id_aplicacion, nonce):
        Auditoria.registrar('codigo_aplicacion_repetido', tipo='aplicacion', id_cliente=id_aplicacion)
        return False
    return True
