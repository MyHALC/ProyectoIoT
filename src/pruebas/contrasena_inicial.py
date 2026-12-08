"""Ayudante de pruebas: cambia la contraseña provisional de un administrador desde la terminal.

    python pruebas/contrasena_inicial.py      (desde src, con el backend corriendo en BACKEND_URL o :8000)

Hace falta porque el front actual pide 'perfil_administrador' justo después del login y el backend, mientras la
contraseña es provisional, solo permite contrasena_inicial/salir/perfil/sesion_actual. Usa el protocolo normal
(login por reto/HMAC y la acción cifrada contrasena_inicial); no toca la base directamente.
"""
import os
import sys
from getpass import getpass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402
from cliente.cliente_autenticacion import ClienteAutenticacion, ErrorAutenticacion  # noqa: E402
from seguridad.almacen_llaves import AlmacenLlaves  # noqa: E402


def main():
    alias = input('Administrador (correo o usuario): ').strip()
    identidad = AlmacenLlaves('administrador').cargar(alias)
    if not identidad:
        print('Ese administrador no está en el almacén local (revisa IOT_CLIENTE_DIR).')
        return 1
    actual = getpass('Contraseña provisional: ')
    nueva = getpass('Contraseña nueva (12 a 128 caracteres): ')
    if nueva != getpass('Repite la contraseña nueva: '):
        print('Las contraseñas no coinciden.')
        return 1
    with httpx.Client(timeout=20) as http:
        cliente = ClienteAutenticacion(http, 'administrador', identidad, contrasena=actual,
                                       servidor=os.getenv('BACKEND_URL', 'http://127.0.0.1:8000'))
        try:
            salida = cliente.peticion('contrasena_inicial', {'contrasena_nueva': nueva}, reintegrar=False)
        except ErrorAutenticacion as error:
            print('El backend lo rechazó:', error.detalle)
            return 1
    print('Contraseña cambiada.' if salida['ok'] else f"No se cambió: {salida['resultado']}")
    return 0 if salida['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
