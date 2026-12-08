"""Alta local de la primera aplicación, autorizada por el máster del despliegue."""
if __package__ in (None, ''):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi import HTTPException
from pydantic import ValidationError
from controllers.aplicaciones_controller import AplicacionesController
from db.sql import obtener_sessionmaker
from schemas.aplicacion_schema import AplicacionRegistroRequest
from herramientas.comun import Consola


def main():
    try:
        with obtener_sessionmaker()() as db:
            master = Consola.administrador(db)
            datos = AplicacionRegistroRequest(
                nombre=input('Nombre de la aplicación: ').strip(),
                tipo_app=input('Tipo (admin/users): ').strip(),
                origen_cors=input('Origen HTTP de la aplicación (opcional): ').strip() or None)
            # Delega validación de máster, SQL y vinculación; no crea códigos externos.
            aplicacion = AplicacionesController().registrar_aplicacion(datos, db, master)
            print('Aplicación registrada. ID público para id_app:', aplicacion.id_pub)
        return 0
    except (ValueError, ValidationError, HTTPException) as error:
        print(error.detail if isinstance(error, HTTPException) else str(error))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
