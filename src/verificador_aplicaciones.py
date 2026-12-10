import hmac
import time

from cryptography.exceptions import InvalidTag

from db.mysql.repositorio import RepositorioIdentidades
from db.sql import obtener_sessionmaker
from seguridad import codigo_aplicacion
from seguridad.auditoria import Auditoria
from seguridad.confianza import Confianza


def _llave_aplicacion(id_aplicacion):
    with obtener_sessionmaker()() as db:
        entidad = RepositorioIdentidades(db).por_id('aplicacion', id_aplicacion)
        return Confianza.llave(entidad)


def verificar(id_aplicacion, codigo_verificacion):
    if type(id_aplicacion) is not int or not 1 <= id_aplicacion <= 4294967295:
        return False
    try:
        emitido, firma = codigo_aplicacion.leer(codigo_verificacion)
        if abs(time.time() - emitido) > codigo_aplicacion.CODIGO_TTL:
            raise ValueError('Código vencido.')
        llave = _llave_aplicacion(id_aplicacion)
        esperada = codigo_aplicacion.firmar(llave, id_aplicacion, emitido)
        if not hmac.compare_digest(esperada, firma):
            raise ValueError('Firma inválida.')
    except (ValueError, TypeError, KeyError, InvalidTag):
        Auditoria.registrar('codigo_aplicacion_invalido', tipo='aplicacion', id_cliente=id_aplicacion)
        return False
    return True
