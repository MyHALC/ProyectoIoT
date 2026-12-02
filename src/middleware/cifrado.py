'''
Modulo de cifrado con AES-GCM con cryptography
'''
import base64
import os
from sqlalchemy import select
from db.mysql.models import Usuario, Administrador, Contrasena
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from db.redis.connection import redis_client
from db.redis.session_repository import _clave, obtener_sesion

LLAVE_MAESTRA_TEXTO = os.getenv("LLAVE_MAESTRA")                        # El .env ya lo cargó db/redis/connection.py
if not LLAVE_MAESTRA_TEXTO:                                             # Falta o está vacía
    raise RuntimeError("Falta LLAVE_MAESTRA en el archivo .env")
LLAVE_MAESTRA = base64.b64decode(LLAVE_MAESTRA_TEXTO, validate=True)    # Base64 -> bytes (falla si no es Base64 válido)
if len(LLAVE_MAESTRA) not in (16, 24, 32):                              # AES solo acepta llaves de 16, 24 o 32 bytes
    raise RuntimeError("LLAVE_MAESTRA no tiene un tamaño válido para AES")
'''
````````````````````Funciones micelaneas para uso general dentro del módulo de cifrado````````````````````
'''

def crear_aad(id_pub):                                                  # AAD: amarra el mensaje al id_pub de su dueño
    return str(id_pub).encode("utf-8")                                  # 2791890037 -> b"2791890037"

def cifrar(llave, pl, iv, aad):                                         # Cifra con AES-GCM; el aad entra en el tag pero no se cifra
    aesgcm = AESGCM(llave)
    texto_cifrado = aesgcm.encrypt(iv, pl, aad)
    return texto_cifrado

def descifrar(llave, pl_c, iv, aad):                                    # Descifra con AES-GCM; si el aad no coincide lanza InvalidTag
    aesgcm = AESGCM(llave)
    pl = aesgcm.decrypt(iv, pl_c, aad)
    return pl

def obtener_llave_usuario(db, id_cliente, tipo_cuenta):                 # Obtiene la Sub descifrada de un usuario o de un administrador
    if tipo_cuenta == "usuario":
        cuenta = Usuario                                                # Tabla usuarios
        propietario = Contrasena.id_priv_usuario                        # Columna de contrasenas que apunta al usuario
    elif tipo_cuenta == "administrador":
        cuenta = Administrador                                          # Tabla administradores
        propietario = Contrasena.id_priv_admin                          # Columna de contrasenas que apunta al administrador
    else:
        raise ValueError("Tipo de cuenta no válido")                    # Mismo mensaje que usa crear_sesion del equipo

    consulta = (
        select(Contrasena.llave_hmac_cifrada)                           # Columna de la Sub cifrada
        .join(cuenta, cuenta.id_priv == propietario)                    # Une la cuenta con su fila de contrasenas
        .where(cuenta.id_pub == id_cliente)                             # Filtra por el ID público
    )

    llave_usuario_guardada = db.scalar(consulta)                       # Ejecuta la consulta y obtiene la llave del usuario cifrada del usuario

    if llave_usuario_guardada is None:                                 # Si no se encuentra la llave del usuario cifrada, devuelve None
        return None

    llave_maestra = LLAVE_MAESTRA                                      # Ya validada al arrancar
    llave_usuario_bytes = base64.b64decode(llave_usuario_guardada)     # Decodifica la llave del usuario cifrada desde base64
    iv = llave_usuario_bytes[:12]                                      # Extrae el vector de inicialización (IV) de los primeros 12 bytes
    llave_usuario_cifrada = llave_usuario_bytes[12:]                   # Extrae la parte cifrada de la llave del usuario

    llave_usuario = descifrar(llave_maestra, llave_usuario_cifrada, iv, None) # La Sub guardada se cifró sin AAD
    return llave_usuario                                               # Devuelve la llave del usuario descifrada

def obtener_llave_sesion(id_sesion):
    llave_texto = redis_client.hget(_clave(id_sesion), "llave_sesion")  # Busca en session:<sha256(id_sesion)> el campo llave_sesion
    if llave_texto is None:                                             # No existe la sesión, ya expiró o no tiene llave
        return None
    return base64.b64decode(llave_texto)                                # Base64 -> bytes

'''
````````````````````Funciones para cifrar y descifrar datos de login y sesiones genéricas usando llaves de usuario y llaves de sesión.````````````````````
'''


def descifrar_login(db, id_cliente, tipo_cuenta, pl_c, iv):
    sub = obtener_llave_usuario(db, id_cliente, tipo_cuenta)
    if sub is None:
        return None
    return descifrar(sub, pl_c, iv, crear_aad(id_cliente))

def cifrar_login(db, id_cliente, tipo_cuenta, pl, iv):
    sub = obtener_llave_usuario(db, id_cliente, tipo_cuenta)
    if sub is None:
        return None
    return cifrar(sub, pl, iv, crear_aad(id_cliente))


def descifrar_generico(id_sesion, pl_c, iv):
    llave_sesion = obtener_llave_sesion(id_sesion)
    sesion = obtener_sesion(id_sesion)                                  # Función del equipo: devuelve tipo_cuenta e id_pub, o None
    if llave_sesion is None or sesion is None:
        return None
    return descifrar(llave_sesion, pl_c, iv, crear_aad(sesion["id_pub"]))


def cifrar_generico(id_sesion, pl, iv):
    llave_sesion = obtener_llave_sesion(id_sesion)
    sesion = obtener_sesion(id_sesion)
    if llave_sesion is None or sesion is None:
        return None
    return cifrar(llave_sesion, pl, iv, crear_aad(sesion["id_pub"]))
