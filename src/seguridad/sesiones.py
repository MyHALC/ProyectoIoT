import secrets
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config import config
from db.redis.auth_repository import RepositorioAutenticacion
from seguridad.cifrado import ProtectorLlaves, contexto_sesion, decodificar, obtener_llave_sesion
from seguridad.protocolo import Protocolo
from . import sesiones_redis


class RepositorioSesiones:
    def __init__(self):
        self.autenticacion = RepositorioAutenticacion(prefijo=config.prefijo)

    @staticmethod
    def referencia_cliente(entidad):
        return sesiones_redis.referencia_cliente(entidad.tipo, entidad.id_pub)

    @staticmethod
    def contador(id_sesion):
        return sesiones_redis.contador(id_sesion)

    @staticmethod
    def derivar_llave(entidad, id_sesion, epoca):
        # Vincula la llave a la identidad y a la época vigente de Redis.
        from seguridad.confianza import Confianza
        contexto = Protocolo.json(['IoT-Hogar/sesion/v3', config.servidor, entidad.tipo,
                                  entidad.id_priv, entidad.id_pub, epoca])
        material = decodificar(config.maestra) + Confianza.llave(entidad)
        return HKDF(algorithm=hashes.SHA256(), length=32,
                    salt=id_sesion.encode('ascii'), info=contexto).derive(material)

    def crear(self, entidad):
        ttl = config.duracion_sesion(entidad.tipo)
        protector = ProtectorLlaves(config.maestra)
        provisional = protector.proteger(secrets.token_bytes(32), b'sesion-pendiente')
        id_sesion = sesiones_redis.crear_sesion(entidad.tipo, entidad.id_pub, provisional, ttl=ttl)
        referencia = self.referencia_cliente(entidad)
        try:
            for _ in range(8):
                epoca = self.autenticacion.epoca()
                llave = self.derivar_llave(entidad, id_sesion, epoca)
                protegida = protector.proteger(llave, contexto_sesion(id_sesion))
                if sesiones_redis.guardar_sesion(id_sesion, referencia, protegida, ttl,
                                                 epoca, self.autenticacion.epoca_clave):
                    return {'id_sesion': id_sesion, 'llave_sesion': Protocolo.base64(llave),
                            'id_cliente': entidad.id_pub, 'tipo': entidad.tipo,
                            'expira': int(time.time()) + ttl,
                            'proposito': 'inicio-sesion', 'servidor': config.servidor}
            raise RuntimeError('Hay otros inicios de sesion simultaneos. Intenta de nuevo.')
        except BaseException:
            sesiones_redis.eliminar_sesion(id_sesion)
            raise

    def obtener(self, id_sesion):
        registro = sesiones_redis.obtener_sesion(id_sesion)
        if registro is None:
            return None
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
        return sesiones_redis.registrar_peticion(id_sesion, contador_peticion, epoca,
                                                 self.autenticacion.epoca_clave)

    def cerrar(self, id_sesion, registro):
        referencia = sesiones_redis.referencia_cliente(registro['tipo_cuenta'], registro['id_pub'])
        sesiones_redis.cerrar_sesion(id_sesion, referencia)

    def invalidar(self, entidad):
        actual = sesiones_redis.id_sesion_actual(self.referencia_cliente(entidad))
        if actual:
            self.cerrar(actual, {'tipo_cuenta': entidad.tipo, 'id_pub': entidad.id_pub})

    @staticmethod
    def referencias():
        yield from sesiones_redis.recorrer_sesiones()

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
