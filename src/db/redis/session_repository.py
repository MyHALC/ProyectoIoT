import hashlib
import secrets
import os

from db.redis.connection import redis_client


SESSION_TTL = 1800  # 30 minutos
SESSION_COOKIE = "iot_sid"
COOKIE_PATH = "/api"

COOKIE_SECURE = (
    os.getenv("COOKIE_SECURE", "false").lower() == "true"
)


def _clave(session_id: str) -> str:

    identificador = hashlib.sha256(
        session_id.encode("utf-8")
    ).hexdigest()

    return f"session:{identificador}"


def crear_sesion(
    tipo_cuenta: str,
    id_pub: int,
    llave_sesion: str | None = None,
    ttl: int = SESSION_TTL,
) -> str:

    if tipo_cuenta not in ("usuario", "administrador", "dispositivo", "aplicacion"):
        raise ValueError("Tipo de cuenta no válido")
    if ttl <= 0:
        raise ValueError("La duración de la sesión debe ser positiva")

    if id_pub <= 0:
        raise ValueError("Identificador no válido")

    session_id = secrets.token_urlsafe(32)
    clave = _clave(session_id)

    datos = {"tipo_cuenta": tipo_cuenta, "id_pub": str(id_pub)}
    if llave_sesion is not None:
        if not isinstance(llave_sesion, str) or not llave_sesion:
            raise ValueError("La llave de sesion debe ser texto no vacio")
        datos["llave_sesion"] = llave_sesion

    with redis_client.pipeline(transaction=True) as pipe:

        for campo, valor in datos.items():
            pipe.hset(clave, campo, valor)

        pipe.expire(clave, ttl)

        pipe.execute()

    return session_id


def obtener_sesion(session_id: str) -> dict | None:

    with redis_client.pipeline(transaction=False) as pipe:

        pipe.hgetall(_clave(session_id))
        pipe.ttl(_clave(session_id))

        datos, tiempo_restante = pipe.execute()

    if not datos or tiempo_restante <= 0:
        return None

    try:
        tipo_cuenta = datos["tipo_cuenta"]
        id_pub = int(datos["id_pub"])

    except (KeyError, TypeError, ValueError):
        return None

    if tipo_cuenta not in ("usuario", "administrador", "dispositivo", "aplicacion"):
        return None

    if id_pub <= 0:
        return None

    return {
        "tipo_cuenta": tipo_cuenta,
        "id_pub": id_pub,
        "segundos_restantes": tiempo_restante
    }

def eliminar_sesion(session_id: str) -> None:

    redis_client.delete(
        _clave(session_id)
    )
