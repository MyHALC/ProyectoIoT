"""Código HMAC para los mensajes de una entidad (aplicación, usuario, dispositivo).

Paquete que viaja (lo del pizarrón):

    {
        "id_pub": 2791890037,          # quién manda el mensaje
        "sal":    "<hex aleatorio>",   # valor nuevo en cada mensaje
        "iv":     "<base64>",          # del cifrado AES-GCM (utils/cifrado.py)
        "pl_c":   "<base64>",          # los datos cifrados
        "codigo": "<hex>"              # HMAC-SHA256 de todo lo anterior
    }

- Quien ENVÍA (front / aplicación) calcula el codigo con armar_paquete().
- Quien RECIBE (back) lo vuelve a calcular con abrir_paquete() y lo compara.
  Si alguien cambia un solo carácter del paquete o no tiene la llave, el codigo no coincide.

La llave es la de la entidad (la Sub / llave_hmac). Se usa para cifrar y, derivada con
HKDF, para el HMAC, así cada uso tiene su propia llave.
"""
import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from utils.cifrado import desempaquetar, empaquetar


def _llave_hmac(llave: bytes) -> bytes:
    """Saca de la llave de la entidad otra llave solo para el HMAC."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"codigo-hmac").derive(llave)


def generar_codigo(llave: bytes, id_pub, sal: str, iv: str, pl_c: str) -> str:
    """HMAC-SHA256 de id_pub|sal|iv|pl_c, en hexadecimal."""
    mensaje = f"{id_pub}|{sal}|{iv}|{pl_c}".encode("utf-8")
    return hmac.new(_llave_hmac(llave), mensaje, hashlib.sha256).hexdigest()


def armar_paquete(datos: dict, llave: bytes, id_pub) -> dict:
    """ENVIAR: cifra los datos y les agrega id_pub, sal y codigo."""
    cifrado = empaquetar(datos, llave, id_pub)             # {"pl_c", "iv"}
    sal = secrets.token_hex(16)                            # 32 caracteres aleatorios
    codigo = generar_codigo(llave, id_pub, sal, cifrado["iv"], cifrado["pl_c"])
    return {"id_pub": id_pub, "sal": sal, **cifrado, "codigo": codigo}


def abrir_paquete(paquete: dict, llave: bytes) -> dict:
    """RECIBIR: comprueba el codigo y, si es correcto, descifra los datos."""
    try:
        id_pub, sal = paquete["id_pub"], paquete["sal"]
        iv, pl_c, codigo = paquete["iv"], paquete["pl_c"], paquete["codigo"]
    except (KeyError, TypeError) as e:
        raise ValueError("Faltan campos: se esperaba id_pub, sal, iv, pl_c y codigo.") from e

    esperado = generar_codigo(llave, id_pub, sal, iv, pl_c)
    if not hmac.compare_digest(esperado, str(codigo)):     # compara sin revelar dónde difiere
        raise ValueError("El codigo HMAC no coincide: el paquete fue alterado o la llave es otra.")

    return desempaquetar({"pl_c": pl_c, "iv": iv}, llave, id_pub)
