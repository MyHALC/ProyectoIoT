from redis.exceptions import AuthenticationError, RedisError, ResponseError
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from db.redis.connection import redis_client
from db.sql import obtener_engine
from seguridad.redis import obtener_redis


def error_mariadb(error):
    codigo = error.orig.args[0] if error.orig.args else None
    if codigo == 1049:
        return 'Crea la base iot2 antes de ejecutar el despliegue.'
    if codigo in (1044, 1045, 1142):
        return 'Revisa DB_USER, DB_PASSWORD y los permisos de esa cuenta sobre iot2.'
    return 'Comprueba que el contenedor de MariaDB esté encendido (docker compose up -d), DB_HOST y DB_PORT.'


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
        cache = obtener_redis()
        if not cache.ping() or not redis_client.ping() or not cache.info('server').get('run_id') or cache.eval('return 1', 0) != 1:
            raise RuntimeError('Redis no respondió a las comprobaciones del protocolo.')
    except AuthenticationError:
        raise RuntimeError('Redis rechazó las credenciales. Revisa REDIS_URL.') from None
    except ResponseError:
        raise RuntimeError('Redis debe permitir PING, INFO y EVAL. Revisa la configuración.') from None
    except ValueError:
        raise RuntimeError('REDIS_URL inválida. Ejemplo local: redis://127.0.0.1:6379/1.') from None
    except RedisError:
        raise RuntimeError('Redis no responde. Comprueba que el contenedor de Redis esté encendido y revisa REDIS_URL (puerto 6379).') from None
