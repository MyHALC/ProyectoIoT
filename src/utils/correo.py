


class CorreoError(Exception):
    """El correo no pudo enviarse; el alta debe deshacerse."""


def enviar_contrasena_provisional(correo, nombre, contrasena):
    # >>> AQUÍ SE CONECTA EL MÓDULO DE CORREO <<<
    raise CorreoError('El módulo de correo todavía no está conectado (utils/correo.py).')
