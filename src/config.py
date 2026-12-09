import os
from pathlib import Path
import re
from urllib.parse import urlsplit, urlunsplit
from dotenv import load_dotenv


class Configuracion:
    archivo = Path(__file__).resolve().with_name('.env')

    def __init__(self):
        load_dotenv(self.archivo)
        self.servidor = 'iot-hogar-local-v1'
        self.modo = os.getenv('AUTENTICACION_MODO', 'reto').strip().lower()
        self.ttl = 60 * int(os.getenv('MINUTOS_SESION', '30'))
        self.ttl_aplicacion = 60 * int(os.getenv('MINUTOS_SESION_APLICACION', '240'))
        self.reto_ttl = 120
        self.hmac_ttl = 60
        redis_host = os.getenv('REDIS_HOST', '127.0.0.1')
        redis_port = os.getenv('REDIS_PORT', '6379')
        redis = urlsplit(os.getenv('REDIS_URL', f'redis://{redis_host}:{redis_port}/0'))
        if redis.scheme != 'redis' or not redis.hostname or redis.username or redis.password or redis.query:
            raise ValueError('El módulo original requiere Redis con host y puerto, sin credenciales en REDIS_URL.')
        if redis.path not in ('', '/', '/0'):
            raise ValueError('Solo se usa la base 0 del módulo original. Configura REDIS_URL con /0.')
        os.environ['REDIS_HOST'] = redis.hostname
        os.environ['REDIS_PORT'] = str(redis.port or 6379)
        self.redis_url = urlunsplit(redis._replace(path='/0'))
        self.prefijo = os.getenv('REDIS_PREFIJO', 'iot2:')
        self.mongo_url = os.getenv('MONGO_URL') or os.getenv('MONGO_URI') or 'mongodb://127.0.0.1:27017'
        self.mongo_bd = os.getenv('MONGO_DB', 'iot2_auditoria')
        self.mongo_telemetria = os.getenv('MONGO_DATABASE', 'iot')
        os.environ['MONGO_URI'] = self.mongo_url
        os.environ['MONGO_DATABASE'] = self.mongo_telemetria
        self.maestra = os.getenv('LLAVE_MAESTRA', '').strip()
        self.bd = os.environ.setdefault('DB_NAME', 'iot2')
        os.environ.setdefault('DB_USER', 'iot_app')
        origenes_env = [
            origen.strip().rstrip('/')
            for origen in os.getenv('ORIGENES_CORS', '').split(',')
            if origen.strip() and origen.strip() != '*'
        ]
        self.origenes_cors = origenes_env or ['http://127.0.0.1:5000', 'http://localhost:5000']
        if (self.modo not in {'reto', 'hmac'} or self.ttl <= 0 or
                self.ttl_aplicacion <= 0 or not self.prefijo):
            raise ValueError('Revisa el modo, la duración de sesión y el prefijo Redis.')

    def duracion_sesion(self, tipo):
        return self.ttl_aplicacion if tipo == 'aplicacion' else self.ttl

    def verificar_bd(self):
        pruebas = os.getenv('IOT2_PRUEBAS') == '1' and re.fullmatch(r'iot2_pruebas_[0-9a-f]{12}', self.bd)
        if self.bd != 'iot2' and not pruebas:
            raise ValueError('Esta versión requiere la base iot2. La base anterior se conserva aparte.')


config = Configuracion()
