"""Logica de Andrea adaptada a los repositorios que proporciona el ZIP."""
import json
import secrets
import time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from redis.exceptions import WatchError
from seguridad.cifrado import config
from db.redis.connection import redis_client
from db.redis import session_repository as sesiones, redis_repository as cache
from db.redis.auth_repository import RepositorioAutenticacion
from seguridad.cifrado import ProtectorLlaves, contexto_sesion, decodificar, obtener_llave_sesion
from seguridad.protocolo import Protocolo


class RepositorioSesiones:
    def __init__(self):
        self.cache = redis_client
        self.autenticacion = RepositorioAutenticacion(prefijo=config.prefijo)

    @staticmethod
    def referencia_cliente(entidad):
        return f'{config.prefijo}cliente:{entidad.tipo}:{entidad.id_pub}'

    @staticmethod
    def contador(id_sesion):
        return f'{config.prefijo}contador:{id_sesion}'

    @staticmethod
    def derivar_llave(entidad, id_sesion, epoca):
        # Vincula la llave a la confianza y al arranque actual sin guardarlos como campos.
        from seguridad.confianza import Confianza
        contexto = Protocolo.json(['IoT-Hogar/sesion/v3', config.servidor, entidad.tipo,
                                  entidad.id_priv, entidad.id_pub, epoca])
        material = decodificar(config.maestra) + Confianza.llave(entidad)
        return HKDF(algorithm=hashes.SHA256(), length=32,
                    salt=id_sesion.encode('ascii'), info=contexto).derive(material)

    def crear(self, entidad):
        # El hash, el contador, la referencia y la entrega vencen al mismo tiempo.
        ttl = sesiones.duracion_sesion(entidad.tipo, config.ttl)
        # El modulo original genera el ID; la llave definitiva se publica antes de entregarlo.
        protector = ProtectorLlaves(config.maestra)
        provisional = protector.proteger(secrets.token_bytes(32), b'sesion-pendiente')
        id_sesion = sesiones.crear_sesion(entidad.tipo, entidad.id_pub, provisional)
        clave = sesiones._clave(id_sesion)
        referencia = cache._clave(self.referencia_cliente(entidad))
        contador = cache._clave(self.contador(id_sesion))
        try:
            for _ in range(8):
                epoca = self.autenticacion.epoca()
                llave = self.derivar_llave(entidad, id_sesion, epoca)
                protegida = protector.proteger(llave, contexto_sesion(id_sesion))
                with self.cache.pipeline() as pipe:
                    try:
                        pipe.watch(clave, referencia, self.autenticacion.epoca_clave)
                        if (pipe.ttl(clave) <= 0 or
                                pipe.get(self.autenticacion.epoca_clave) != epoca):
                            raise RuntimeError('Redis cambio durante el inicio de sesion.')
                        anterior = pipe.get(referencia)
                        anterior = json.loads(anterior) if anterior else None
                        pipe.multi()
                        # El hash conserva solo los tres campos del contrato acordado.
                        pipe.hset(clave, 'llave_sesion', protegida)
                        pipe.expire(clave, ttl)
                        # El indice y contador son valores de la cache generica del ZIP.
                        pipe.set(referencia, json.dumps(id_sesion), ex=ttl)
                        pipe.set(contador, json.dumps(0), ex=ttl)
                        if anterior:
                            pipe.delete(sesiones._clave(anterior), cache._clave(self.contador(anterior)))
                        pipe.execute()
                        return {'id_sesion': id_sesion, 'llave_sesion': Protocolo.base64(llave),
                                'id_cliente': entidad.id_pub, 'tipo': entidad.tipo,
                                'expira': int(time.time()) + ttl,
                                'proposito': 'inicio-sesion', 'servidor': config.servidor}
                    except WatchError:
                        continue
            raise RuntimeError('Hay otros inicios de sesion simultaneos. Intenta de nuevo.')
        except BaseException:
            sesiones.eliminar_sesion(id_sesion)
            raise

    def obtener(self, id_sesion):
        registro = sesiones.obtener_sesion(id_sesion)
        if registro is None:
            return None
        nombre = f"{config.prefijo}cliente:{registro['tipo_cuenta']}:{registro['id_pub']}"
        if cache.obtener_valor(nombre) != id_sesion:
            return None
        if not self.cache.hexists(sesiones._clave(id_sesion), 'llave_sesion'):
            return None
        # expira se calcula desde el TTL, no es un campo adicional en Redis.
        return {**registro, 'expira': int(time.time()) + registro['segundos_restantes']}

    def validar_sesion(self, id_sesion, llave_sesion):
        if not isinstance(id_sesion, str) or not isinstance(llave_sesion, str):
            return False
        try:
            if self.obtener(id_sesion) is None:
                return False
            guardada = obtener_llave_sesion(id_sesion)
            return guardada is not None and secrets.compare_digest(decodificar(llave_sesion), guardada)
        except (ValueError, TypeError, KeyError, InvalidTag):
            return False

    def comprobar_identidad(self, id_sesion, entidad):
        epoca = self.autenticacion.epoca()
        esperada = self.derivar_llave(entidad, id_sesion, epoca)
        guardada = obtener_llave_sesion(id_sesion)
        if guardada is None or not secrets.compare_digest(esperada, guardada):
            raise ValueError('La confianza o el arranque de Redis cambiaron.')
        return epoca

    def registrar_peticion(self, id_sesion, contador_peticion, epoca=None):
        if type(contador_peticion) is not int or contador_peticion <= 0:
            return -1
        epoca = epoca if epoca is not None else self.autenticacion.epoca()
        clave = sesiones._clave(id_sesion)
        contador = cache._clave(self.contador(id_sesion))
        for _ in range(8):
            with self.cache.pipeline() as pipe:
                try:
                    pipe.watch(clave, contador, self.autenticacion.epoca_clave)
                    ttl = pipe.ttl(clave)
                    ultimo = pipe.get(contador)
                    if ttl <= 0 or ultimo is None or pipe.get(self.autenticacion.epoca_clave) != epoca:
                        return -1
                    if contador_peticion <= int(ultimo):
                        return 0
                    pipe.multi()
                    pipe.set(contador, json.dumps(contador_peticion), ex=ttl)
                    pipe.execute()
                    return 1
                except WatchError:
                    continue
        return -1

    def cerrar(self, id_sesion, registro):
        nombre = f"{config.prefijo}cliente:{registro['tipo_cuenta']}:{registro['id_pub']}"
        referencia = cache._clave(nombre)
        for _ in range(8):
            with self.cache.pipeline() as pipe:
                try:
                    pipe.watch(referencia)
                    actual = pipe.get(referencia)
                    actual = json.loads(actual) if actual else None
                    pipe.multi()
                    pipe.delete(sesiones._clave(id_sesion), cache._clave(self.contador(id_sesion)))
                    if actual == id_sesion:
                        pipe.delete(referencia)
                    pipe.execute()
                    return
                except WatchError:
                    continue
        raise RuntimeError('La sesion cambio durante su cierre. Intenta de nuevo.')

    def invalidar(self, entidad):
        actual = cache.obtener_valor(self.referencia_cliente(entidad))
        if actual:
            self.cerrar(actual, {'tipo_cuenta': entidad.tipo, 'id_pub': entidad.id_pub})

    @staticmethod
    def referencias():
        prefijo = config.prefijo + 'cliente:'
        for nombre in cache.listar_claves():
            if nombre.startswith(prefijo):
                tipo, publico = nombre[len(prefijo):].split(':')
                yield nombre, tipo, int(publico), cache.obtener_valor(nombre)

    def inspeccionar(self):
        for _, tipo, publico, id_sesion in self.referencias():
            registro = self.obtener(id_sesion) if id_sesion else None
            if registro:
                yield {'id_cliente': publico, 'tipo': tipo,
                       'TTL_segundos': registro['segundos_restantes'], 'llave_guardada_cifrada': True}

    def revocar_caducadas(self):
        retiradas = 0
        for _, tipo, publico, id_sesion in self.referencias():
            if id_sesion and self.obtener(id_sesion) is None:
                self.cerrar(id_sesion, {'tipo_cuenta': tipo, 'id_pub': publico})
                retiradas += 1
        return retiradas
