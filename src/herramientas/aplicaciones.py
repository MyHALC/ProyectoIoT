"""Alta local de una aplicación (frontend) autorizada por el administrador máster.

    python -m herramientas.aplicaciones      (desde src)

Igual que herramientas/dispositivos.py: la llave queda en el almacén local de aplicaciones
(IOT_CLIENTE_DIR/aplicacion o privado_aplicaciones_iot2) y se imprime el id_pub que va en
APLICACION_ID del .env del front.
"""
if __package__ in (None, ''):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi import HTTPException
from pydantic import ValidationError
from controllers.registro_controller import RegistroEntidades
from db.sql import obtener_sessionmaker
from schemas.identidad import RegistroAplicacion
from herramientas.comun import Consola


def main():
    try:
        with obtener_sessionmaker()() as db:
            admin = Consola.administrador(db)
            datos = RegistroAplicacion(nombre=input('Nombre de la aplicación: ').strip(),
                                       tipo_app=input('Tipo (admin/users): ').strip(),
                                       origen_cors=input('Origen del front (ej. http://127.0.0.1:5000, vacío = ninguno): ').strip() or None)
            app = RegistroEntidades.aplicacion(datos, db, admin)
            print('Aplicación registrada. En el .env del front pon: APLICACION_ID=' + str(app['id_pub']))
        return 0
    except ValidationError:
        print('Revisa los datos de la aplicación (nombre de hasta 50 caracteres, tipo admin o users, origen http(s)).')
    except HTTPException as error:
        print(error.detail)
    except ValueError as error:
        print(error)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
