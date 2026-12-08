if __package__ in (None, ''):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import argparse
import json
import os
from pathlib import Path
from pymongo.errors import PyMongoError
from sqlalchemy import inspect, select, func
from seguridad.cifrado import config
from db.sql import obtener_engine, obtener_sessionmaker
from db.mysql.base import Base
from db.mysql.repositorio import RepositorioIdentidades
from db.redis.connection import redis_client
from seguridad.auditoria import Auditoria
from seguridad.sesiones import RepositorioSesiones


class Inspeccion:
    @staticmethod
    def auditoria():
        # Lee el mismo historial local que escribe Auditoria.registrar().
        carpeta = Path(os.getenv('IOT_LOG_DIR', str(Path(__file__).resolve().parents[1] / 'logs')))
        ruta = carpeta / 'auditoria.jsonl'
        if ruta.is_file():
            for linea in ruta.read_text(encoding='utf-8').splitlines()[-10:]:
                print(linea)
        return 0

    @staticmethod
    def mariadb():
        engine = obtener_engine()
        with obtener_sessionmaker()() as db:
            tablas = set(inspect(engine).get_table_names())
            print('Base:', engine.url.database)
            for tabla in Base.metadata.sorted_tables:
                if tabla.name in tablas:
                    print(tabla.name, db.scalar(select(func.count()).select_from(tabla)))

    @staticmethod
    def sesiones():
        filas = list(RepositorioSesiones().inspeccionar())
        for fila in filas:
            print(json.dumps(fila, ensure_ascii=False))
        print('Sesiones encontradas:', len(filas))

    @staticmethod
    def marcas():
        cache = redis_client
        for grupo in ('reto', 'hmac'):
            ttls = [cache.ttl(clave) for clave in cache.scan_iter(match=f'{config.prefijo}{grupo}:*')]
            print(grupo, {'cantidad': len(ttls), 'TTL_segundos': ttls})

    @staticmethod
    def cuentas():
        with obtener_sessionmaker()() as db:
            repo = RepositorioIdentidades(db)
            for tipo in ('usuario', 'administrador', 'dispositivo', 'aplicacion'):
                for cuenta in repo.listar(tipo):
                    print(tipo, json.dumps(cuenta.publica(), ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Consulta de solo lectura, sin contraseñas ni llaves.')
    acciones = ('mariadb', 'sesiones', 'marcas', 'cuentas', 'auditoria')
    parser.add_argument('--ver', choices=(*acciones, 'todo'), default='todo')
    opcion = parser.parse_args().ver
    for nombre in acciones:
        if opcion in ('todo', nombre):
            estado = getattr(Inspeccion, nombre)()
            if estado:
                raise SystemExit(estado)
