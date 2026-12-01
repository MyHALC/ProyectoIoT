import hashlib
import json
import logging
import secrets
import time
from redis.exceptions import RedisError, WatchError
from config import config
from db.redis import session_repository as modulo_sesiones
from seguridad.cifrado import ProtectorLlaves, contexto_sesion
from seguridad.protocolo import Protocolo
from .redis import obtener_redis


class RepositorioSesiones:
    def __init__(self, cache=None):
        self.cache = cache if cache is not None else obtener_redis()
        self.epoca_clave = config.prefijo + 'epoca'

    @staticmethod
    def clave(id_sesion):
        return 'sesion:' + id_sesion

    @staticmethod
    def indice(entidad):
        return f'{config.prefijo}cliente:{entidad.tipo}:{entidad.id_priv}'

    def epoca(self):
        # Si Redis reinicia o pierde su estado, los paquetes anteriores caducan inmediatamente.
        run_id = self.cache.info('server')['run_id'] + ':'
        nueva = run_id + secrets.token_hex(16)
        return self.cache.eval("""
            local vieja=redis.call('GET',KEYS[1]);
            if vieja and string.sub(vieja,1,string.len(ARGV[1]))==ARGV[1] then return vieja end;
            redis.call('SET',KEYS[1],ARGV[2]); return ARGV[2];
        """, 1, self.epoca_clave, run_id, nueva)

    def emitir_reto(self, entidad):
        epoca = self.epoca()
        reto = {'reto_id': secrets.token_hex(24), 'nonce': secrets.token_hex(32), 'id_cliente': entidad.id_pub,
                'tipo': entidad.tipo, 'servidor': config.servidor, 'epoca': epoca,
                'huella': hashlib.sha256(entidad.llave.encode('ascii')).hexdigest(),
                'expira': int(time.time()) + config.reto_ttl}
        clave = config.prefijo + 'reto:' + reto['reto_id']
        self.cache.set(clave, Protocolo.json(reto).decode(), ex=config.reto_ttl)
        return reto

    def consumir_reto(self, reto):
        if reto['epoca'] != self.epoca() or reto['expira'] <= time.time():
            return False
        clave = config.prefijo + 'reto:' + reto['reto_id']
        return bool(self.cache.eval("""
            if redis.call('GET',KEYS[2])~=ARGV[2] or redis.call('GET',KEYS[1])~=ARGV[1] then return 0 end;
            return redis.call('DEL',KEYS[1]);
        """, 2, clave, self.epoca_clave, Protocolo.json(reto).decode(), reto['epoca']))

    def reservar_hmac(self, entidad, nonce, epoca):
        if self.epoca() != epoca:
            return False
        clave = f'{config.prefijo}hmac:{entidad.tipo}:{entidad.id_priv}:{nonce}'
        return bool(self.cache.eval("""
            if redis.call('GET',KEYS[1])~=ARGV[1] then return 0 end;
            return redis.call('SET',KEYS[2],'1','EX',ARGV[2],'NX') and 1 or 0;
        """, 2, self.epoca_clave, clave, epoca, config.hmac_ttl * 2 + 1))

    def crear(self, entidad, llave_identidad):
        persona = entidad.tipo in ('usuario', 'administrador')
        id_sesion = (modulo_sesiones.crear_sesion(entidad.tipo, entidad.id_pub)
                     if persona else secrets.token_urlsafe(32))
        try:
            if persona and config.ttl != modulo_sesiones.SESSION_TTL:
                if not modulo_sesiones.redis_client.expire(modulo_sesiones._clave(id_sesion), config.ttl):
                    raise RuntimeError('La sesión del módulo original venció antes de vincularla.')
            resultado, anterior = self.crear_contexto(entidad, llave_identidad, id_sesion)
        except Exception:
            if persona:
                self.retirar_sesion_persona(id_sesion)
            raise
        if persona and anterior:
            self.retirar_sesion_persona(anterior.removeprefix('sesion:'))
        return resultado

    @staticmethod
    def retirar_sesion_persona(id_sesion):
        try:
            modulo_sesiones.eliminar_sesion(id_sesion)
        except RedisError:
            logging.getLogger(__name__).warning('Redis no pudo retirar el registro del módulo original.')

    def crear_contexto(self, entidad, llave_identidad, id_sesion):
        clave = self.clave(id_sesion)
        indice = self.indice(entidad)
        llave_sesion = secrets.token_bytes(32)
        expira = int(time.time()) + config.ttl
        epoca = self.epoca()
        registro = {'tipo': entidad.tipo, 'id_cliente': entidad.id_pub, 'id_priv': entidad.id_priv,
                    'expira': expira, 'epoca': epoca, 'indice': indice, 'prefijo': config.prefijo,
                    'huella': hashlib.sha256(llave_identidad).hexdigest(),
                    'llave_sesion': ProtectorLlaves(config.maestra).proteger(llave_sesion, contexto_sesion(id_sesion))}
        for _ in range(12):
            with self.cache.pipeline() as tx:
                try:
                    tx.watch(indice, self.epoca_clave)
                    if tx.get(self.epoca_clave) != epoca:
                        raise RuntimeError('Redis reinició durante el inicio de sesión.')
                    anterior = tx.get(indice)
                    tx.multi()
                    if anterior:
                        tx.delete(anterior, anterior + ':repeticiones')
                    tx.hset(clave, mapping=registro)
                    tx.expire(clave, config.ttl)
                    tx.set(indice, clave, ex=config.ttl)
                    tx.execute()
                    break
                except WatchError:
                    continue
        else:
            raise RuntimeError('No se pudo reservar la sesión.')
        resultado = {'id_sesion': id_sesion, 'id_cliente': entidad.id_pub, 'tipo': entidad.tipo,
                'llave_sesion': Protocolo.base64(llave_sesion), 'expira': expira,
                'proposito': 'inicio-sesion', 'servidor': config.servidor}
        return resultado, anterior

    def obtener(self, id_sesion):
        epoca = self.epoca()
        registro = self.cache.hgetall(self.clave(id_sesion))
        if not registro or registro.get('prefijo') != config.prefijo or registro.get('epoca') != epoca:
            return None
        if int(registro['expira']) <= time.time():
            return None
        if registro['tipo'] in ('usuario', 'administrador'):
            persona = modulo_sesiones.obtener_sesion(id_sesion)
            if (persona is None or persona['tipo_cuenta'] != registro['tipo']
                    or persona['id_pub'] != int(registro['id_cliente'])):
                return None
        return registro

    def consumir_peticion(self, id_sesion, peticion_id, epoca):
        clave = self.clave(id_sesion)
        return int(self.cache.eval("""
            local ttl=redis.call('TTL',KEYS[1]);
            if ttl<=0 or redis.call('GET',KEYS[3])~=ARGV[2] then return -1 end;
            if redis.call('SADD',KEYS[2],ARGV[1])==0 then return 0 end;
            redis.call('EXPIRE',KEYS[2],ttl); return 1;
        """, 3, clave, clave + ':repeticiones', self.epoca_clave, peticion_id, epoca))

    def eliminar_clave(self, clave, indice):
        self.cache.eval("""
            redis.call('DEL',KEYS[1],KEYS[2]);
            if redis.call('GET',KEYS[3])==KEYS[1] then redis.call('DEL',KEYS[3]) end;
        """, 3, clave, clave + ':repeticiones', indice)

    def cerrar(self, id_sesion, registro):
        self.eliminar_clave(self.clave(id_sesion), registro['indice'])
        if registro['tipo'] in ('usuario', 'administrador'):
            self.retirar_sesion_persona(id_sesion)

    def invalidar(self, entidad):
        indice = self.indice(entidad)
        clave = self.cache.get(indice)
        if clave:
            self.eliminar_clave(clave, indice)
            if entidad.tipo in ('usuario', 'administrador'):
                self.retirar_sesion_persona(clave.removeprefix('sesion:'))

    def inspeccionar(self):
        for indice in self.cache.scan_iter(match=config.prefijo + 'cliente:*'):
            clave = self.cache.get(indice)
            if clave:
                r = self.cache.hgetall(clave)
                if r:
                    yield {'id_cliente': int(r['id_cliente']), 'tipo': r['tipo'],
                           'TTL_segundos': self.cache.ttl(clave), 'llave_guardada_cifrada': bool(r.get('llave_sesion'))}
