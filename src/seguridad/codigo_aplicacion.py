import hashlib
import hmac
import re
import secrets
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from seguridad.protocolo import Protocolo

VERSION = 'IoT-Hogar/codigo-aplicacion/v1'
CODIGO_TTL = 60
FORMATO = re.compile(r'([0-9]{1,12})\.([0-9a-f]{32})\.([0-9a-f]{64})')


def _llave_codigo(llave, id_aplicacion):
    info = Protocolo.json([VERSION, Protocolo.servidor, int(id_aplicacion)])
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(llave)


def firmar(llave, id_aplicacion, emitido, nonce):
    mensaje = Protocolo.json([int(id_aplicacion), int(emitido), nonce])
    return hmac.digest(_llave_codigo(llave, id_aplicacion), mensaje, hashlib.sha256).hex()


def generar(llave, id_aplicacion, ahora=None):
    emitido = int(time.time() if ahora is None else ahora)
    nonce = secrets.token_hex(16)
    return f'{emitido}.{nonce}.{firmar(llave, id_aplicacion, emitido, nonce)}'


def leer(codigo):
    partes = FORMATO.fullmatch(codigo) if isinstance(codigo, str) else None
    if partes is None:
        raise ValueError('Formato de código inválido.')
    return int(partes[1]), partes[2], partes[3]
