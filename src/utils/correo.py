"""Punto de conexión del módulo de correo para el registro de usuarios y administradores.

El registro genera una contraseña provisional y llama a `enviar_contrasena_provisional` justo antes de
confirmar el alta en MariaDB:
  - si la función termina bien, el alta se confirma;
  - si lanza `CorreoError`, el alta se deshace por completo (la cuenta no se crea).
No registrar ni devolver la contraseña.

Aquí se conecta el envío real de servicios/correo.py (Gmail con SMTP/SSL). Si CORREO_REMITENTE y
CORREO_CLAVE_APP no están en el .env, el envío falla y la cuenta no se crea (comportamiento seguro).
"""
from servicios.correo import Correo


class CorreoError(Exception):
    """El correo no pudo enviarse; el alta debe deshacerse."""


def enviar_contrasena_provisional(correo, nombre, contrasena, *, usuario='', tipo='usuario'):
    if not Correo.enviar_bienvenida(correo, nombre, usuario, contrasena, tipo):
        raise CorreoError('No se pudo enviar el correo con la contraseña provisional.')
