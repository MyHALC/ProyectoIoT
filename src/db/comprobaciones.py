from redis.exceptions import AuthenticationError, RedisError, ResponseError
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from db.redis.connection import redis_client
from db.sql import obtener_engine


def error_mariadb(error):
    codigo = error.orig.args[0] if error.orig.args else None
    if codigo == 1049:
        return 'Crea la base iot2 antes de ejecutar el despliegue.'
    if codigo in (1044, 1045, 1142):
        return 'Revisa DB_USER, DB_PASSWORD y los permisos de esa cuenta sobre iot2.'
    return 'Comprueba el servicio de Windows, DB_HOST y DB_PORT (3306 por defecto).'


def comprobar_mariadb():
    try:
        with obtener_engine().connect() as db:
            db.execute(text('SELECT 1'))
    except OperationalError as error:
        raise RuntimeError(error_mariadb(error)) from None
    except ValueError as error:
        raise RuntimeError(str(error)) from None


def comprobar_redis():
    try:
        cache = redis_client
        if not cache.ping():
            raise RuntimeError('Redis/Memurai no respondió a las comprobaciones del protocolo.')
    except AuthenticationError:
        raise RuntimeError('Redis/Memurai rechazó las credenciales. Revisa REDIS_URL.') from None
    except ResponseError:
        raise RuntimeError('Redis/Memurai debe permitir los comandos de lectura y escritura. Revisa la configuración.') from None
    except ValueError:
        raise RuntimeError('REDIS_URL inválida. Ejemplo local: redis://127.0.0.1:6379/0.') from None
    except RedisError:
        raise RuntimeError('Redis/Memurai no responde. Inicia el servicio Memurai y revisa REDIS_URL (puerto 6379).') from None


def comprobar_mongodb():
    from fastapi import HTTPException
    from controllers.registros_iot_controller import verificar_conexion_mongo
    try:
        return verificar_conexion_mongo()
    except HTTPException as error:
        raise RuntimeError(error.detail) from None
