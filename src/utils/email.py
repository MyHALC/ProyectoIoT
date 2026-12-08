"""Envío de correos del sistema.

Las credenciales SMTP NUNCA van en el código: se leen del .env (ver .env.example).
CORREO_MODO=smtp    envía por SMTP_SSL (Gmail: puerto 465 y contraseña de aplicación).
CORREO_MODO=archivo no envía nada: escribe el mensaje en logs/correos_prueba.jsonl (solo pruebas locales).
"""
import json
import os
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

import config as _config  # noqa: F401  (carga el .env antes de leer las variables)


class CorreoError(RuntimeError):
    """No se pudo enviar el correo."""


def _modo():
    return os.getenv('CORREO_MODO', 'smtp').strip().lower()


def _enviar(destinatario, asunto, texto):
    if _modo() == 'archivo':
        carpeta = Path(os.getenv('IOT_LOG_DIR', str(Path(__file__).resolve().parents[1] / 'logs')))
        carpeta.mkdir(parents=True, exist_ok=True)
        registro = {'fecha': datetime.now(timezone.utc).isoformat(), 'para': destinatario,
                    'asunto': asunto, 'texto': texto}
        with open(carpeta / 'correos_prueba.jsonl', 'a', encoding='utf-8') as archivo:
            archivo.write(json.dumps(registro, ensure_ascii=False) + '\n')
        return
    host = os.getenv('SMTP_HOST', 'smtp.gmail.com')
    puerto = int(os.getenv('SMTP_PORT', '465'))
    usuario = os.getenv('SMTP_USER', '').strip()
    clave = os.getenv('SMTP_PASSWORD', '')
    if not usuario or not clave:
        raise CorreoError('Falta SMTP_USER / SMTP_PASSWORD en el .env.')
    mensaje = EmailMessage()
    mensaje['Subject'] = asunto
    mensaje['From'] = os.getenv('SMTP_FROM', usuario)
    mensaje['To'] = destinatario
    mensaje.set_content(texto)
    try:
        with smtplib.SMTP_SSL(host, puerto, timeout=15) as smtp:
            smtp.login(usuario, clave)
            smtp.send_message(mensaje)
    except (smtplib.SMTPException, OSError) as error:
        raise CorreoError('No se pudo enviar el correo.') from error


def enviar_correo_bienvenida(destinatario: str, nombre: str):
    _enviar(destinatario, '¡Bienvenido a nuestro sistema!',
            f'¡Felicidades {nombre}! Has sido dado de alta correctamente en nuestro sistema.')


def enviar_contrasena_provisional(destinatario: str, nombre: str, contrasena: str):
    _enviar(destinatario, 'Tu alta en el sistema IoT: contraseña provisional',
            f'Hola {nombre},\n\nHas sido dado de alta en el sistema.\n'
            f'Tu contraseña provisional es:\n\n    {contrasena}\n\n'
            'Inicia sesión con ella; el sistema te pedirá cambiarla antes de continuar. '
            'No compartas este mensaje y bórralo después de cambiar la contraseña.')
