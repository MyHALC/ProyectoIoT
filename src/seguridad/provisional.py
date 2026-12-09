"""Generador de contraseñas provisionales (alta de usuarios y administradores)."""
import secrets

# Sin caracteres ambiguos (0/O, 1/l/I): la contraseña se copia desde un correo.
_MAYUSCULAS = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
_MINUSCULAS = 'abcdefghijkmnopqrstuvwxyz'
_DIGITOS = '23456789'
_SIMBOLOS = '!@#$%*+-?'

LONGITUD_MINIMA = 12
LONGITUD_POR_DEFECTO = 14


def generar_contrasena_provisional(longitud=LONGITUD_POR_DEFECTO):
    if longitud < LONGITUD_MINIMA:
        raise ValueError(f'La longitud mínima es {LONGITUD_MINIMA} caracteres.')
    todos = _MAYUSCULAS + _MINUSCULAS + _DIGITOS + _SIMBOLOS
    caracteres = [secrets.choice(_MAYUSCULAS), secrets.choice(_MINUSCULAS),
                  secrets.choice(_DIGITOS), secrets.choice(_SIMBOLOS)]
    caracteres += [secrets.choice(todos) for _ in range(longitud - len(caracteres))]
    secrets.SystemRandom().shuffle(caracteres)
    return ''.join(caracteres)
