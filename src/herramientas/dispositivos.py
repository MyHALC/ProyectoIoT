if __package__ in (None, ''):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pydantic import ValidationError
import argparse
import json
import os
from pathlib import Path
from controllers.dispositivos_controller import DispositivosController
from db.sql import obtener_sessionmaker
from db.mysql.repositorio import RepositorioIdentidades
from db.mysql.models import DispositivoRegistrado
from seguridad.confianza import Confianza
from seguridad.protocolo import Protocolo
from schemas.identidad import RegistroDispositivo
from herramientas.comun import Consola


def main():
    parser = argparse.ArgumentParser(description='Registrar o preparar la identidad de un dispositivo real.')
    parser.add_argument('--exportar', type=int, help='ID público del dispositivo que se va a provisionar')
    parser.add_argument('--archivo', type=Path, help='Archivo local para cargar la identidad en el equipo')
    opciones = parser.parse_args()
    if opciones.exportar is not None and opciones.archivo is None:
        parser.error('--exportar requiere --archivo')
    try:
        with obtener_sessionmaker()() as db:
            admin = Consola.administrador(db)
            if opciones.exportar is not None:
                exportar_identidad(db, admin, opciones.exportar, opciones.archivo)
                print('Identidad preparada para cargarla en el dispositivo real.')
                return 0
            datos = RegistroDispositivo(nombre=input('Nombre del dispositivo: '), tipo_disp=input('Tipo de dispositivo: '))
            equipo = DispositivosController().registrar(datos, db, admin)
            print('Dispositivo vinculado. ID público para configurar en el dispositivo real:', equipo['id_pub'])
        return 0
    except ValidationError:
        print('Revisa los datos del dispositivo.')
    except ValueError as error:
        print(error)
    return 1


def exportar_identidad(db, administrador, id_publico, archivo):
    # Alta local autorizada: este archivo se entrega al hardware, no se publica.
    entidad = RepositorioIdentidades(db).por_id('dispositivo', id_publico)
    if entidad is None or (not administrador.fila.es_master and db.get(
            DispositivoRegistrado, (administrador.id_priv, entidad.id_priv)) is None):
        raise ValueError('El dispositivo no está registrado a este administrador.')
    Confianza.llave(administrador)
    llave = Confianza.llave(entidad)
    datos = {'id_cliente': entidad.id_pub, 'tipo': 'dispositivo',
             'servidor': Protocolo.servidor, 'version': 3, 'llave': Protocolo.base64(llave)}
    archivo = Path(archivo)
    # No sobrescribe un archivo anterior ni imprime la llave en la terminal.
    with os.fdopen(os.open(archivo, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='utf-8') as salida:
        json.dump(datos, salida, ensure_ascii=False)


if __name__ == '__main__':
    raise SystemExit(main())
