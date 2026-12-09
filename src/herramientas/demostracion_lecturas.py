"""Herramienta para demostrar los endpoints sin conectar dispositivos físicos.

cargar: guarda lecturas ficticias usando el registro existente de MongoDB.
consultar: muestra los dispositivos y su última lectura mediante el backend.
historial: muestra las mediciones guardadas llamando al endpoint de historial.
No cambia la estructura de la BD. Cada carga agrega registros de demostración.
"""
if __package__ in (None, ''):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import argparse
from datetime import datetime, timedelta, timezone
from getpass import getpass
import json

import httpx
from fastapi import HTTPException
from sqlalchemy.exc import SQLAlchemyError

from cliente.cliente_autenticacion import ClienteAutenticacion, ErrorAutenticacion
from controllers.dispositivos_controller import DispositivosController
from controllers.registros_iot_controller import RegistrosIoTController
from db.mysql.repositorio import RepositorioIdentidades
from db.sql import obtener_sessionmaker
from herramientas.comun import Consola
from seguridad.almacen_llaves import AlmacenLlaves
from seguridad.protocolo import Protocolo


class LecturasDemostracion:
    @staticmethod
    def generar(cantidad=20):
        # Los valores son ficticios: se generan aquí, nunca en la consulta HTTP.
        if not 1 <= cantidad <= 1000:
            raise ValueError('Usa entre 1 y 1000 lecturas.')
        ahora = datetime.now(timezone.utc)
        for numero in range(cantidad):
            yield {
                'fecha_generacion': (ahora - timedelta(minutes=5 * (cantidad - numero - 1))).isoformat(),
                'payload': {
                    'temperatura': round(23 + (numero % 6) * 0.6, 1),
                    'humedad': 45 + numero % 10,
                    'consumo_kwh': round(0.10 + (numero % 5) * 0.02, 2),
                },
            }

    @classmethod
    def cargar(cls, db, administrador, id_dispositivo, cantidad=20):
        # Comprueba el dispositivo existente y los permisos del administrador.
        if administrador.tipo != 'administrador':
            raise ValueError('La carga de demostración requiere un administrador.')
        if not 1 <= cantidad <= 1000:
            raise ValueError('Usa entre 1 y 1000 lecturas.')
        DispositivosController.consultar_por_id({'id_pub': id_dispositivo}, db, administrador)
        dispositivo = RepositorioIdentidades(db).por_id('dispositivo', id_dispositivo)
        if not dispositivo.fila.activo:
            raise ValueError('El dispositivo debe estar activo.')
        guardadas = 0
        for datos in cls.generar(cantidad):
            # Reutiliza el registro existente y guarda en la colección MongoDB actual.
            # Es una carga local autorizada; no demuestra un envío desde hardware real.
            try:
                RegistrosIoTController.registrar(datos, dispositivo)
            except HTTPException as error:
                raise ValueError(f'Se guardaron {guardadas} de {cantidad} lecturas. {error.detail}') from error
            guardadas += 1
        return guardadas

    @staticmethod
    def consultar(http, identidad, contrasena, servidor, filtros, *, historial=False):
        # Autentica al administrador con el protocolo que ya utiliza el proyecto.
        cliente = ClienteAutenticacion(http, 'administrador', identidad,
                                       contrasena=contrasena, servidor=servidor)
        sesion = cliente.iniciar_sesion()
        accion = 'historial_lecturas' if historial else 'consultar_dispositivos'
        ruta = '/api/registros-iot/historial' if historial else '/api/dispositivos/consulta/'
        paquete, contador = Protocolo.construir_peticion(sesion, accion, filtros)
        respuesta = http.post(servidor.rstrip('/') + ruta, json=paquete)
        cuerpo = ClienteAutenticacion._revisar(respuesta)
        # Muestra el resultado descifrado, sin imprimir llaves ni tokens de sesión.
        resultado = Protocolo.descifrar_respuesta(cuerpo, sesion, contador)
        if not resultado['ok']:
            raise ValueError('La consulta no pudo completarse.')
        return resultado['resultado']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('accion', choices=['cargar', 'consultar', 'historial'])
    parser.add_argument('--id-dispositivo', type=int)
    parser.add_argument('--cantidad', type=int, default=20)
    parser.add_argument('--limite', type=int, default=10)
    parser.add_argument('--cantidad-a-omitir', type=int, default=0)
    parser.add_argument('--servidor', default='http://127.0.0.1:8000')
    args = parser.parse_args()
    if args.accion in ('cargar', 'historial') and args.id_dispositivo is None:
        parser.error('Para cargar o ver el historial, indica --id-dispositivo con el ID público existente.')
    try:
        if args.accion == 'cargar':
            with obtener_sessionmaker()() as db:
                admin = Consola.administrador(db)
                cantidad = LecturasDemostracion.cargar(db, admin, args.id_dispositivo, args.cantidad)
            print(f'Se guardaron {cantidad} lecturas ficticias en MongoDB para el dispositivo {args.id_dispositivo}.')
        else:
            alias = input('Administrador (usuario o correo): ').strip()
            identidad = AlmacenLlaves('administrador').cargar(alias)
            if identidad is None:
                raise ValueError('No se encontró la identidad local de ese administrador. Usa el mismo entorno del despliegue.')
            contrasena = getpass('Contraseña del administrador: ')
            filtros = {'limite': args.limite, 'cantidad_a_omitir': args.cantidad_a_omitir,
                       'incluir_ultima_lectura': True}
            if args.id_dispositivo is not None:
                filtros['id_pub'] = args.id_dispositivo
            if args.accion == 'historial':
                # Traduce el nombre de consola al parámetro del historial existente.
                filtros = {'id_cliente': args.id_dispositivo, 'limite': args.limite,
                           'desplazamiento': args.cantidad_a_omitir}
            with httpx.Client(timeout=15) as http:
                resultado = LecturasDemostracion.consultar(http, identidad, contrasena, args.servidor, filtros,
                                                           historial=args.accion == 'historial')
            print(json.dumps(resultado, ensure_ascii=False, indent=2))
        return 0
    except HTTPException as error:
        print(f'Error {error.status_code}: {error.detail}')
    except SQLAlchemyError:
        print('No se pudo consultar MariaDB. Comprueba el servicio y la configuración existente.')
    except httpx.HTTPError:
        print('No se pudo contactar al backend. Comprueba la dirección y que esté iniciado.')
    except (ValueError, OSError, ErrorAutenticacion) as error:
        print(error)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
