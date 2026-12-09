import json
import secrets
import time

from db.redis.connection import redis_client


class RepositorioAutenticacion:
    def __init__(self, cache=None, prefijo="iot2:"):
        self.cache = cache if cache is not None else redis_client
        self.prefijo = prefijo
        self.epoca_clave = prefijo + "epoca"

    @staticmethod
    def _json(datos):
        return json.dumps(
            datos,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )

    def epoca(self):
        """Obtiene la época vigente y la renueva si Redis reinició."""
        arranque = self.cache.info("server")["run_id"] + ":"
        nueva = arranque + secrets.token_hex(16)

        script = """
            local anterior = redis.call('GET', KEYS[1]);

            if anterior and
               string.sub(anterior, 1, string.len(ARGV[1])) == ARGV[1] then
                return anterior;
            end;

            redis.call('SET', KEYS[1], ARGV[2]);
            return ARGV[2];
        """

        return self.cache.eval(
            script, 1, self.epoca_clave, arranque, nueva
        )

    def guardar_reto(self, reto, ttl=120):
        """Guarda el reto generado por autenticación durante 120 segundos."""
        if ttl <= 0:
            raise ValueError("La duración debe ser positiva.")

        clave = self.prefijo + "reto:" + reto["reto_id"]

        return bool(
            self.cache.set(clave, self._json(reto), ex=ttl)
        )

    def consumir_reto(self, reto):
        """Comprueba y elimina el reto en una sola operación."""
        if reto["epoca"] != self.epoca():
            return False

        if reto["expira"] <= time.time():
            return False

        clave = self.prefijo + "reto:" + reto["reto_id"]

        script = """
            if redis.call('GET', KEYS[2]) ~= ARGV[2] or
               redis.call('GET', KEYS[1]) ~= ARGV[1] then
                return 0;
            end;

            return redis.call('DEL', KEYS[1]);
        """

        return bool(
            self.cache.eval(
                script,
                2,
                clave,
                self.epoca_clave,
                self._json(reto),
                reto["epoca"],
            )
        )

    def reservar_hmac(self, tipo, id_priv, nonce, epoca, ventana=60):
        """Registra el nonce una sola vez; rechaza los repetidos."""
        if ventana <= 0:
            raise ValueError("La ventana debe ser positiva.")

        if self.epoca() != epoca:
            return False

        clave = f"{self.prefijo}hmac:{tipo}:{id_priv}:{nonce}"
        duracion = ventana * 2 + 1

        script = """
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then
                return 0;
            end;

            return redis.call(
                'SET', KEYS[2], '1', 'EX', ARGV[2], 'NX'
            ) and 1 or 0;
        """

        return bool(
            self.cache.eval(
                script,
                2,
                self.epoca_clave,
                clave,
                epoca,
                duracion,
            )
        )
