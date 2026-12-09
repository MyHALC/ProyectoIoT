import json

from redis.exceptions import WatchError

from config import config
from db.redis import redis_repository as cache, session_repository as sesiones
from db.redis.connection import redis_client
from db.redis.session_repository import crear_sesion, eliminar_sesion


def referencia_cliente(tipo, id_pub):
    return f'{config.prefijo}cliente:{tipo}:{id_pub}'


def contador(id_sesion):
    return f'{config.prefijo}contador:{id_sesion}'


def id_sesion_actual(referencia):
    return cache.obtener_valor(referencia)


def guardar_sesion(id_sesion, referencia, llave_protegida, ttl, epoca, clave_epoca):
    clave = sesiones._clave(id_sesion)
    clave_referencia = cache._clave(referencia)
    clave_contador = cache._clave(contador(id_sesion))
    with redis_client.pipeline() as pipe:
        try:
            pipe.watch(clave, clave_referencia, clave_epoca)
            if pipe.ttl(clave) <= 0 or pipe.get(clave_epoca) != epoca:
                raise RuntimeError('Redis cambio durante el inicio de sesion.')
            anterior = pipe.get(clave_referencia)
            anterior = json.loads(anterior) if anterior else None
            pipe.multi()
            pipe.hset(clave, 'llave_sesion', llave_protegida)
            pipe.expire(clave, ttl)
            pipe.set(clave_referencia, json.dumps(id_sesion), ex=ttl)
            pipe.set(clave_contador, json.dumps(0), ex=ttl)
            if anterior:
                pipe.delete(sesiones._clave(anterior), cache._clave(contador(anterior)))
            pipe.execute()
            return True
        except WatchError:
            return False


def obtener_sesion(id_sesion):
    registro = sesiones.obtener_sesion(id_sesion)
    if registro is None:
        return None
    referencia = referencia_cliente(registro['tipo_cuenta'], registro['id_pub'])
    if id_sesion_actual(referencia) != id_sesion:
        return None
    if not redis_client.hexists(sesiones._clave(id_sesion), 'llave_sesion'):
        return None
    return registro


def registrar_peticion(id_sesion, contador_peticion, epoca, clave_epoca):
    clave = sesiones._clave(id_sesion)
    clave_contador = cache._clave(contador(id_sesion))
    for _ in range(8):
        with redis_client.pipeline() as pipe:
            try:
                pipe.watch(clave, clave_contador, clave_epoca)
                ttl = pipe.ttl(clave)
                ultimo = pipe.get(clave_contador)
                if ttl <= 0 or ultimo is None or pipe.get(clave_epoca) != epoca:
                    return -1
                if contador_peticion <= int(ultimo):
                    return 0
                pipe.multi()
                pipe.set(clave_contador, json.dumps(contador_peticion), ex=ttl)
                pipe.execute()
                return 1
            except WatchError:
                continue
    return -1


def cerrar_sesion(id_sesion, referencia):
    clave_referencia = cache._clave(referencia)
    for _ in range(8):
        with redis_client.pipeline() as pipe:
            try:
                pipe.watch(clave_referencia)
                actual = pipe.get(clave_referencia)
                actual = json.loads(actual) if actual else None
                pipe.multi()
                pipe.delete(sesiones._clave(id_sesion), cache._clave(contador(id_sesion)))
                if actual == id_sesion:
                    pipe.delete(clave_referencia)
                pipe.execute()
                return
            except WatchError:
                continue
    raise RuntimeError('La sesion cambio durante su cierre. Intenta de nuevo.')


def recorrer_sesiones():
    prefijo = config.prefijo + 'cliente:'
    for nombre in cache.listar_claves():
        if nombre.startswith(prefijo):
            tipo, publico = nombre[len(prefijo):].split(':')
            yield nombre, tipo, int(publico), id_sesion_actual(nombre)
