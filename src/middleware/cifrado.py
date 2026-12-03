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

# La llave maestra se valida en el despliegue y al iniciar el servidor.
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

def obtener_llave_usuario(db, id_cliente, tipo_cuenta):
    # Reutiliza el almacenamiento protegido de identidades, incluidos dispositivos.
    from seguridad.cifrado import obtener_llave_usuario as recuperar
    return recuperar(db, id_cliente, tipo_cuenta)

def obtener_llave_sesion(id_sesion):
    from seguridad.cifrado import obtener_llave_sesion as recuperar
    return recuperar(id_sesion)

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
