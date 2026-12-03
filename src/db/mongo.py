from functools import lru_cache

from pymongo import MongoClient
from pymongo.errors import ConfigurationError, OperationFailure, PyMongoError
from mongoengine.connection import ConnectionFailure

from config import config
from db.mongodb.connection import MONGO_COLECCION, conectar_mongodb


SERIE_IOT = {'timeField': 'fecha_generacion', 'metaField': 'id_priv_dispositivo'}


@lru_cache(maxsize=1)
def cliente_mongo():
    return MongoClient(config.mongo_url, appname='iot2', timeoutMS=1200, tz_aware=True)


def eventos_auditoria():
    return cliente_mongo()[config.mongo_bd]['eventos']


def coleccion_registros_iot(*, preparar=False):
    try:
        bd = conectar_mongodb()[config.mongo_telemetria]
        con_nombre = {'name': MONGO_COLECCION}
        with bd.list_collections(filter=con_nombre) as colecciones:
            existente = next(colecciones, None)
        if existente is None and preparar:
            try:
                bd.command('create', MONGO_COLECCION, timeseries=SERIE_IOT)
            except OperationFailure as error:
                if error.code != 48:  # Otro proceso puede haber creado la colección.
                    raise
            with bd.list_collections(filter=con_nombre) as colecciones:
                existente = next(colecciones, None)
    except (ConfigurationError, ConnectionFailure, ValueError):
        raise RuntimeError('Revisa MONGO_URL y MONGO_DATABASE en backend/.env.') from None
    except OperationFailure as error:
        if error.code in (13, 18):
            raise RuntimeError('MongoDB rechazó las credenciales o el acceso a la base de telemetría.') from None
        raise RuntimeError('MongoDB no pudo comprobar o preparar la colección de telemetría.') from None
    except PyMongoError:
        raise RuntimeError('MongoDB no responde. Inicia su servicio y revisa MONGO_URL (puerto 27017).') from None
    if existente is None:
        raise RuntimeError('Falta registros_iot. Ejecuta mantenimiento.py preparar-mongo.')
    serie = existente.get('options', {}).get('timeseries', {})
    if any(serie.get(campo) != valor for campo, valor in SERIE_IOT.items()):
        raise RuntimeError('registros_iot debe ser una serie temporal con fecha_generacion e id_priv_dispositivo.')
    return bd[MONGO_COLECCION]
