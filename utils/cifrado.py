"""Comunicación cifrada entre el frontend (Flask) y el backend de Luis (FastAPI).

Compatible con src/middleware/cifrado.py y src/schemas/cifrado_schema.py del backend.

Formato:
    Texto plano:  un objeto JSON {} con lo que pide o responde el endpoint.

    Login:        {"pl_c": "<base64>", "iv": "<base64>", "id_cliente": <id_pub>}
                  llave = Sub del usuario
    Genérico:     {"pl_c": "<base64>", "iv": "<base64>"}  + cookie iot_sid
                  llave = llave de sesión
    Respuesta:    {"pl_c": "<base64>", "iv": "<base64>"}

Cifrado: AES-GCM, IV aleatorio de 12 bytes en cada mensaje, AAD = id_pub como texto.
Este módulo no sabe de dónde salen las llaves: se le pasan como bytes.
"""
import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def crear_aad(id_pub) -> bytes:
    """Igual que en el backend: 2791890037 -> b"2791890037"."""
    return str(id_pub).encode("utf-8")


def empaquetar(datos: dict, llave: bytes, id_pub) -> dict:
    """dict -> {"pl_c", "iv"} listo para mandar al backend."""
    if not isinstance(datos, dict):
        raise ValueError("Los datos deben ser un objeto JSON {}.")
    pl = json.dumps(datos).encode("utf-8")                   # dict -> texto JSON -> bytes
    iv = os.urandom(12)                                      # IV nuevo en cada mensaje (nunca repetirlo)
    pl_c = AESGCM(llave).encrypt(iv, pl, crear_aad(id_pub))
    return {
        "pl_c": base64.b64encode(pl_c).decode("ascii"),      # bytes -> Base64 -> texto
        "iv": base64.b64encode(iv).decode("ascii"),
    }


def empaquetar_login(datos: dict, sub: bytes, id_cliente: int) -> dict:
    """Igual que empaquetar, pero agrega id_cliente para que el backend encuentre la Sub."""
    paquete = empaquetar(datos, sub, id_cliente)
    paquete["id_cliente"] = id_cliente
    return paquete


def desempaquetar(paquete: dict, llave: bytes, id_pub) -> dict:
    """{"pl_c", "iv"} recibido del backend -> dict original."""
    try:
        pl_c = base64.b64decode(paquete["pl_c"], validate=True)
        iv = base64.b64decode(paquete["iv"], validate=True)
    except (KeyError, TypeError, ValueError) as e:
        raise ValueError('Se esperaba un JSON con la forma {"pl_c": "...", "iv": "..."}.') from e
    try:
        pl = AESGCM(llave).decrypt(iv, pl_c, crear_aad(id_pub))
    except (InvalidTag, ValueError) as e:
        raise ValueError("El mensaje fue alterado o la llave no corresponde.") from e
    datos = json.loads(pl)
    if not isinstance(datos, dict):
        raise ValueError("Lo descifrado no es un objeto JSON {}.")
    return datos
