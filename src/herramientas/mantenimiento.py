if __package__ in (None, ''):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import argparse
from db.comprobaciones import comprobar_mariadb, comprobar_mongodb, comprobar_redis
from db.mysql.esquema import EsquemaIoT2
from db.sql import obtener_engine
from herramientas.inspeccion import Inspeccion
from seguridad.sesiones import RepositorioSesiones


class Mantenimiento:
    @staticmethod
    def limpiar_sesiones():
        # Ejecuta la limpieza de sesiones inválidas y cuenta sus referencias retiradas.
        retiradas = RepositorioSesiones().revocar_caducadas()
        print(f'Referencias de sesiones caducadas retiradas: {retiradas}')
        print('Redis elimina automáticamente las sesiones cuando vence su TTL.')
        return 0

    @staticmethod
    def conexiones():
        errores = 0
        for nombre, comprobar in (('MariaDB', comprobar_mariadb), ('Redis/Memurai', comprobar_redis),
                                  ('MongoDB', comprobar_mongodb)):
            try:
                comprobar()
            except RuntimeError as error:
                errores += 1
                print(f'{nombre}: NO DISPONIBLE. {error}')
            else:
                print(f'{nombre}: CONEXIÓN CORRECTA')
        return int(errores > 0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Herramientas de mantenimiento de iot2.')
    parser.add_argument('accion', choices=('conexiones', 'esquema', 'cuentas', 'limpiar-sesiones'))
    accion = parser.parse_args().accion
    if accion == 'limpiar-sesiones':
        raise SystemExit(Mantenimiento.limpiar_sesiones())
    if accion == 'conexiones':
        raise SystemExit(Mantenimiento.conexiones())
    if accion == 'esquema':
        EsquemaIoT2(obtener_engine()).verificar()
        print('El esquema coincide con los modelos del ZIP. No se modifico la base.')
    else:
        Inspeccion.cuentas()
