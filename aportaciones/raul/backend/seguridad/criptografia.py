import base64
import hashlib
import hmac
import json
import os
import secrets
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def obtener_maestra_servidor() -> bytes:
    """Obtiene y valida LLAVE_MAESTRA en Base64 (32 bytes / 256 bits) desde entorno (sin fallback)."""
    valor_b64 = os.getenv("LLAVE_MAESTRA", "").strip()
    if not valor_b64:
        raise RuntimeError("LLAVE_MAESTRA no está configurada en el entorno.")

    try:
        alt = b"-_" if ("-" in valor_b64 or "_" in valor_b64) else None
        llave = base64.b64decode(valor_b64, altchars=alt, validate=True)
    except Exception as exc:
        raise RuntimeError("LLAVE_MAESTRA no tiene formato Base64 válido.") from exc

    if len(llave) != 32:
        raise RuntimeError("LLAVE_MAESTRA debe decodificar exactamente a 32 bytes.")

    return llave


def normalizar_operacion(metodo: str, ruta: str | None = None) -> str:
    """Normaliza la operación HTTP como '<METODO> /ruta' sin barra final redundante."""
    if ruta is None:
        partes = metodo.strip().split(None, 1)
        if len(partes) != 2:
            raise ValueError("La operación debe tener el formato '<METODO> /ruta'")
        metodo_limpio, ruta_limpia = partes[0], partes[1]
    else:
        metodo_limpio, ruta_limpia = metodo.strip(), ruta.strip()

    ruta_norm = ruta_limpia.split("?", 1)[0].strip()
    if not ruta_norm.startswith("/"):
        raise ValueError("La ruta debe iniciar con '/'")
    if len(ruta_norm) > 1:
        ruta_norm = ruta_norm.rstrip("/")
    return f"{metodo_limpio.upper()} {ruta_norm}"


def _cifrar_bytes_aes_gcm(
    llave_32: bytes, datos: bytes, aad: bytes | None = None
) -> str:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(llave_32).encrypt(nonce, datos, aad)
    n_b64 = base64.urlsafe_b64encode(nonce).decode("ascii").rstrip("=")
    c_b64 = base64.urlsafe_b64encode(ct).decode("ascii").rstrip("=")
    return f"s1.{n_b64}.{c_b64}"


def _descifrar_bytes_aes_gcm(
    llave_32: bytes, token: str, aad: bytes | None = None
) -> bytes:
    partes = token.strip().split(".")
    if len(partes) != 3 or partes[0] != "s1":
        raise ValueError("Formato de token AES-256-GCM inválido (se esperaba s1.<iv>.<ct>)")

    def _pad(s: str) -> str:
        return s + "=" * (-len(s) % 4)

    nonce = base64.urlsafe_b64decode(_pad(partes[1]))
    ct = base64.urlsafe_b64decode(_pad(partes[2]))
    return AESGCM(llave_32).decrypt(nonce, ct, aad)


def cifrar_llave_para_bd(llave_32: bytes) -> str:
    return _cifrar_bytes_aes_gcm(obtener_maestra_servidor(), llave_32, b"session-app-v2")


def descifrar_llave_desde_bd(llave_cifrada: str) -> bytes:
    return _descifrar_bytes_aes_gcm(obtener_maestra_servidor(), llave_cifrada, b"session-app-v2")


def cifrar_payload_aes_gcm(llave_32: bytes, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
    return _cifrar_bytes_aes_gcm(llave_32, raw)


def calcular_codigo_hmac_app(
    llave_ses_app_32: bytes,
    id_ses_app: str,
    tipo_app: str,
    operacion: str,
    id_c: int | str,
    pl_c: str,
    sal: str,
) -> str:
    """Calcula HMAC-SHA256 sobre v2|id_ses_app|tipo_app|operacion|id_c|pl_c|sal."""
    op_norm = normalizar_operacion(operacion)
    mensaje = (
        f"v2|{id_ses_app.strip().lower()}|{tipo_app.strip().lower()}|"
        f"{op_norm}|{str(id_c).strip().lower()}|{pl_c.strip()}|{sal.strip()}"
    ).encode("utf-8")
    return hmac.new(llave_ses_app_32, mensaje, hashlib.sha256).hexdigest()


def verificar_codigo_hmac_app(
    llave_ses_app_32: bytes,
    id_ses_app: str,
    tipo_app: str,
    operacion: str,
    id_c: int | str,
    pl_c: str,
    sal: str,
    codigo: str,
) -> bool:
    esperado = calcular_codigo_hmac_app(
        llave_ses_app_32, id_ses_app, tipo_app, operacion, id_c, pl_c, sal
    )
    return hmac.compare_digest(esperado, codigo.strip().lower())
