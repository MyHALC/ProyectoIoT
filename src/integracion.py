from collections import deque
from contextlib import asynccontextmanager
from threading import Lock
from time import monotonic
from fastapi import FastAPI
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from redis.exceptions import RedisError
from sqlalchemy.exc import OperationalError
import uvicorn
from seguridad.cifrado import config
from controllers.autenticacion_controller import AutenticacionController
from db.comprobaciones import comprobar_redis
from db.sql import obtener_engine
from db.mysql.esquema import EsquemaIoT2
from seguridad.cifrado import ProtectorLlaves
from routes import usuarios_routes, administradores_routes, dispositivos_routes, sesiones_routes, registros_iot_routes
from routes import instalacion_routes
from seguridad.auditoria import Auditoria

class LimiteSolicitudes:
    def __init__(self):
        self.lock = Lock()
        self.intentos = {}
        self.ultima_limpieza = 0

    def permitir(self, ip):
        ahora = monotonic()
        with self.lock:
            if ahora - self.ultima_limpieza >= 60:
                self.intentos = {k: v for k, v in self.intentos.items() if v and v[-1] > ahora - 60}
                self.ultima_limpieza = ahora
            cola = self.intentos.setdefault(ip, deque())
            while cola and cola[0] <= ahora - 60:
                cola.popleft()
            if len(cola) >= 30:
                return False
            cola.append(ahora)
            return True

class Servidor:
    def __init__(self, app):
        self.limite = LimiteSolicitudes()
        self.app = app
        self.app.router.lifespan_context = self.preparar
        # Las variantes cifradas toman los métodos/path que coinciden con el login anterior.
        integradas = [r for r in self.app.router.routes if getattr(getattr(r, 'endpoint', None), '__name__', '').startswith('integracion_')]
        claves = {(r.path, metodo) for r in integradas for metodo in r.methods}
        restantes = [r for r in self.app.router.routes if r not in integradas and
                     not any((getattr(r, 'path', None), m) in claves for m in getattr(r, 'methods', []))]
        self.app.router.routes = integradas + restantes
        self.app.include_router(sesiones_routes.comunicacion, prefix='/api/comunicacion', tags=['Comunicacion'])
        self.app.get('/api/autenticacion/configuracion/')(AutenticacionController.configuracion)
        self.app.middleware('http')(self.proteger)
        self.app.add_exception_handler(RedisError, self.servicio_no_disponible)
        self.app.add_exception_handler(OperationalError, self.servicio_no_disponible)
        self.app.add_exception_handler(RequestValidationError, self.datos_invalidos)

    @staticmethod
    @asynccontextmanager
    async def preparar(app):
        if not config.maestra:
            raise RuntimeError('Falta la llave maestra. Ejecuta primero herramientas.despliegue.')
        ProtectorLlaves(config.maestra)
        EsquemaIoT2(obtener_engine()).verificar()
        comprobar_redis()
        yield

    @staticmethod
    def inicio():
        return {'mensaje': 'Servidor IoT funcionando', 'esquema': 'iot2', 'autenticacion': config.modo}

    async def proteger(self, request, call_next):
        ruta = request.url.path
        if request.method == 'POST' and (ruta.endswith(('/reto/', '/login/', '/autenticar/', '/registro/'))
                                         or ruta.startswith('/api/admin/registro/')):
            if not self.limite.permitir(request.client.host if request.client else 'local'):
                return JSONResponse(status_code=429, content={'detail': 'Demasiados intentos. Espera un minuto.'})
        respuesta = await call_next(request)
        if ruta.startswith('/api/'):
            respuesta.headers['Cache-Control'] = 'no-store'
            await run_in_threadpool(Auditoria.registrar, 'endpoint', metodo=request.method, ruta=ruta,
                                    estado=respuesta.status_code)
        return respuesta

    @staticmethod
    async def servicio_no_disponible(request, error):
        return JSONResponse(status_code=503, content={'detail': 'MariaDB o Redis no están disponibles.'})

    @staticmethod
    async def datos_invalidos(request, error):
        return JSONResponse(status_code=422, content={'detail': 'El formato de la petición no es válido.'})

    def ejecutar(self):
        uvicorn.run(self.app, host='127.0.0.1', port=8000)

