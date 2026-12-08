import base64
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
from pathlib import Path
import re
from dotenv import load_dotenv


class Configuracion:
    archivo = Path(__file__).resolve().parents[2] / '.env'

    def __init__(self):
        load_dotenv(self.archivo)
        self.servidor = 'iot-hogar-local-v1'
        self.modo = os.getenv('AUTENTICACION_MODO', 'reto').strip().lower()
        self.ttl = 60 * int(os.getenv('MINUTOS_SESION', '30'))
        self.reto_ttl = 120
        self.hmac_ttl = 60
        # Los módulos de conexión del ZIP conservan sus variables y su única base Redis.
        self.prefijo = os.getenv('REDIS_PREFIJO', 'iot2:')
        self.maestra = os.getenv('LLAVE_MAESTRA', '').strip()
        self.bd = os.environ.setdefault('DB_NAME', 'iot2')
        os.environ.setdefault('DB_USER', 'iot_app')
        if self.modo not in {'reto', 'hmac'} or self.ttl <= 0 or not self.prefijo:
            raise ValueError('Revisa el modo, la duración de sesión y el prefijo Redis.')

    def verificar_bd(self):
        pruebas = os.getenv('IOT2_PRUEBAS') == '1' and re.fullmatch(r'iot2_pruebas_[0-9a-f]{12}', self.bd)
        if self.bd != 'iot2' and not pruebas:
            raise ValueError('Esta versión requiere la base iot2. La base anterior se conserva aparte.')


config = Configuracion()


from middleware import cifrado as modulo_cifrado


cifrar = modulo_cifrado.cifrar
descifrar = modulo_cifrado.descifrar


def cifrar_con_contexto(llave, pl, iv, contexto):
    return modulo_cifrado.cifrar(llave, pl, iv, contexto)


def descifrar_con_contexto(llave, pl_c, iv, contexto):
    return modulo_cifrado.descifrar(llave, pl_c, iv, contexto)


def decodificar(llave):
    datos = base64.b64decode(llave, altchars=b'-_', validate=True)
    if len(datos) != 32:
        raise ValueError('La llave debe tener 32 bytes.')
    return datos


class ProtectorLlaves:
    def __init__(self, maestra):
        self.maestra = decodificar(maestra)

    def proteger(self, llave, contexto):
        iv = secrets.token_bytes(12)
        return base64.b64encode(iv + cifrar_con_contexto(self.maestra, llave, iv, contexto)).decode('ascii')

    def abrir(self, guardada, contexto):
        paquete = base64.b64decode(guardada, validate=True)
        if len(paquete) != 60:
            raise ValueError('Formato de llave cifrada inválido.')
        return descifrar_con_contexto(self.maestra, paquete[12:], paquete[:12], contexto)


def contexto_identidad(entidad):
    # v2: el contexto incluye el sello (SHA-256) de los datos de alta de la entidad.
    # Si un dato sellado cambia en MariaDB fuera de un proceso autorizado, la llave ya no abre.
    from seguridad.sello import resumen
    return f'iot2/identidad/v2/{entidad.tipo}/{entidad.id_priv}/{entidad.id_pub}/{resumen(entidad)}'.encode('ascii')


def contexto_sesion(id_sesion):
    return f'iot2/sesion/{id_sesion}'.encode('ascii')


def obtener_llave_usuario(db, id_cliente, tipo='usuario'):
    from db.mysql.repositorio import RepositorioIdentidades
    entidad = RepositorioIdentidades(db).por_id(tipo, id_cliente)
    if entidad is None or not entidad.fila.activo or not entidad.llave:
        return None
    return ProtectorLlaves(config.maestra).abrir(entidad.llave, contexto_identidad(entidad))


def obtener_llave_sesion(id_sesion):
    from db.redis.session_repository import obtener_sesion, _clave
    from db.redis.connection import redis_client
    registro = obtener_sesion(id_sesion)
    llave = redis_client.hget(_clave(id_sesion), 'llave_sesion') if registro else None
    if llave is None:
        return None
    # Abre la llave protegida en Redis con la maestra y el ID de esta sesión.
    return ProtectorLlaves(config.maestra).abrir(llave, contexto_sesion(id_sesion))



def cifrar_login(db, id_cliente, pl, iv, tipo='usuario', aad=None):
    llave = obtener_llave_usuario(db, id_cliente, tipo)
    return None if llave is None else modulo_cifrado.cifrar_login(db, id_cliente, tipo, pl, iv, aad)



def descifrar_login(db, id_cliente, pl_c, iv, tipo='usuario', aad=None):
    llave = obtener_llave_usuario(db, id_cliente, tipo)
    return None if llave is None else modulo_cifrado.descifrar_login(db, id_cliente, tipo, pl_c, iv, aad)



def cifrar_con_sesion(id_sesion, pl, iv):
    return modulo_cifrado.cifrar_generico(id_sesion, pl, iv)



def descifrar_con_sesion(id_sesion, pl_c, iv):
    return modulo_cifrado.descifrar_generico(id_sesion, pl_c, iv)
