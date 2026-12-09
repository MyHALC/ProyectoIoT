if __package__ in (None, ''):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi import HTTPException
from pydantic import ValidationError

from db.sql import obtener_sessionmaker
from schemas.aplicacion_schema import RegistroAplicacion
from herramientas.comun import Consola
from controllers.aplicaciones_controller import AplicacionesController


def main():
    try:
        with obtener_sessionmaker()() as db:
            admin = Consola.administrador(db)
            datos = RegistroAplicacion(
                nombre=input('Nombre de la aplicación: ').strip(),
                tipo_app=input('Tipo (admin/users): ').strip(),
                origen_cors=input('Origen CORS (opcional): ').strip() or None,
            )
            aplicacion = AplicacionesController().registrar(datos, db, admin)
            print('Aplicación registrada. Configura APLICACION_ID=' + str(aplicacion['id_pub']))
        return 0
    except ValidationError:
        print('Revisa el nombre, el tipo (admin/users) y el origen CORS.')
    except HTTPException as error:
        print(error.detail)
    except ValueError as error:
        print(error)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
