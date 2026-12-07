'''
Modulo de cifrado con AES-GCM con cryptography
'''
import base64
import os
from sqlalchemy import select
from db.mysql.models import Usuario, Administrador, Contrasena
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from db.redis.connection import redis_client
from db.redis.session_repository import _clave

# La llave se valida al desplegar y al arrancar, no al importar este módulo.
'''
````````````````````Funciones micelaneas para uso general dentro del módulo de cifrado````````````````````
'''

def cifrar(llave, pl, iv, aad):                                         # Cifra con AES-GCM; el aad entra en el tag pero no se cifra
    aesgcm = AESGCM(llave)
    texto_cifrado = aesgcm.encrypt(iv, pl, aad)
    return texto_cifrado

def descifrar(llave, pl_c, iv, aad):                                    # Descifra con AES-GCM; si el aad no coincide lanza InvalidTag
    aesgcm = AESGCM(llave)
    pl = aesgcm.decrypt(iv, pl_c, aad)
    return pl

def obtener_llave_usuario(db, id_cliente, tipo_cuenta):
    # Reutiliza la lectura protegida para las cuatro entidades.
    from seguridad.cifrado import obtener_llave_usuario as obtener
    return obtener(db, id_cliente, tipo_cuenta)

def obtener_llave_sesion(id_sesion):
    # Redis conserva la llave cifrada; Base64 por sí solo no es cifrado.
    from seguridad.cifrado import obtener_llave_sesion as obtener
    return obtener(id_sesion)

'''
````````````````````Funciones para cifrar y descifrar datos de login y sesiones genéricas usando llaves de usuario y llaves de sesión.````````````````````
'''


def descifrar_login(db, id_cliente, tipo_cuenta, pl_c, iv, aad):     # aad: lo recibe ya validado por el schema (None en dispositivos)
    sub = obtener_llave_usuario(db, id_cliente, tipo_cuenta)
    if sub is None:
        return None
    return descifrar(sub, pl_c, iv, aad)

def cifrar_login(db, id_cliente, tipo_cuenta, pl, iv, aad):             # aad: el mismo con el que llegó la petición (None en dispositivos)
    sub = obtener_llave_usuario(db, id_cliente, tipo_cuenta)
    if sub is None:
        return None
    return cifrar(sub, pl, iv, aad)


def descifrar_generico(id_sesion, pl_c, iv):                           # Ya hay sesión: no lleva AAD (el AAD solo es para el login)
    llave_sesion = obtener_llave_sesion(id_sesion)
    if llave_sesion is None:                                            # No existe la sesión, ya expiró o no tiene llave
        return None
    return descifrar(llave_sesion, pl_c, iv, None)


def cifrar_generico(id_sesion, pl, iv):                                 # Ya hay sesión: no lleva AAD
    llave_sesion = obtener_llave_sesion(id_sesion)
    if llave_sesion is None:
        return None
    return cifrar(llave_sesion, pl, iv, None)
