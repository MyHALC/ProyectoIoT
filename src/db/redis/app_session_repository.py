import hashlib
import os
import secrets

from cryptography.exceptions import InvalidTag

from db.redis.connection import redis_client
from seguridad.criptografia import cifrar_llave_para_bd, descifrar_llave_desde_bd

APP_SESSION_TTL = int(os.getenv("APP_SESSION_TTL", "7200"))       # 2 horas
NONCE_TTL = int(os.getenv("VERIFICACION_NONCE_TTL", "300"))       # 5 minutos anti-replay


def _clave_sesion_app(id_ses_app: str) -> str:
    huella = hashlib.sha256(id_ses_app.strip().lower().encode("utf-8")).hexdigest()
    return f"session_app:{huella}"


def _clave_nonce_app(id_ses_app: str, sal: str) -> str:
    huella = hashlib.sha256(
        f"{id_ses_app.strip().lower()}:{sal.strip()}".encode("utf-8")
    ).hexdigest()
    return f"nonce_app:{huella}"


def crear_sesion_aplicacion(
    id_pub_app: int,
    tipo_app: str,
    nombre_app: str,
    origen_cors: str,
    ttl: int = APP_SESSION_TTL,
) -> tuple[str, bytes]:
    if tipo_app not in ("admin", "users"):
        raise ValueError("El tipo_app debe ser 'admin' o 'users'")
    if id_pub_app <= 0 or ttl <= 0:
        raise ValueError("Parámetros de sesión inválidos")

    id_ses_app = secrets.token_hex(16)
    llave_ses_app = secrets.token_bytes(32)
    key_app_cifrada = cifrar_llave_para_bd(llave_ses_app)
    clave = _clave_sesion_app(id_ses_app)

    with redis_client.pipeline(transaction=True) as pipe:
        pipe.hset(clave, "APP", str(id_pub_app))
        pipe.hset(clave, "Key_app", key_app_cifrada)
        pipe.hset(clave, "tipo_app", tipo_app)
        pipe.hset(clave, "nombre_app", nombre_app.strip())
        pipe.hset(clave, "origen_cors", origen_cors.strip().rstrip("/").lower())
        pipe.expire(clave, ttl)
        pipe.execute()

    return id_ses_app, llave_ses_app


def obtener_sesion_aplicacion(id_ses_app: str) -> dict | None:
    if not id_ses_app or not id_ses_app.strip():
        return None

    clave = _clave_sesion_app(id_ses_app)
    with redis_client.pipeline(transaction=False) as pipe:
        pipe.hgetall(clave)
        pipe.ttl(clave)
        datos, tiempo_restante = pipe.execute()

    if not datos or tiempo_restante <= 0:
        return None

    try:
        id_pub_app = int(datos["APP"])
        tipo_app = datos["tipo_app"]
        llave_ses_app_bytes = descifrar_llave_desde_bd(datos["Key_app"])
    except (KeyError, TypeError, ValueError, InvalidTag):
        return None

    if tipo_app not in ("admin", "users") or id_pub_app <= 0:
        return None

    return {
        "APP": id_pub_app,
        "ID_ses_app": id_ses_app.strip().lower(),
        "llave_ses_app_bytes": llave_ses_app_bytes,
        "tipo_app": tipo_app,
        "nombre_app": datos.get("nombre_app", ""),
        "origen_cors": datos.get("origen_cors", ""),
        "segundos_restantes": int(tiempo_restante),
    }


def revocar_sesion_aplicacion(id_ses_app: str) -> bool:
    if not id_ses_app or not id_ses_app.strip():
        return False
    return redis_client.delete(_clave_sesion_app(id_ses_app)) > 0


def registrar_nonce_sal(id_ses_app: str, sal: str, ttl: int = NONCE_TTL) -> bool:
    """Consumo atómico del nonce en Redis con `SET clave 1 EX <ttl> NX`."""
    if ttl <= 0 or not id_ses_app or not (sal or "").strip():
        return False
    return bool(redis_client.set(_clave_nonce_app(id_ses_app, sal), "1", ex=ttl, nx=True))
