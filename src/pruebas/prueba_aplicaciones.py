"""Prueba de extremo a extremo de la autenticación de aplicaciones.

Usa MariaDB y Redis reales, pero una base APARTE (iot2_pruebas_xxxxxxxxxxxx) que se crea y se borra al
final; Desde la carpeta src:

    python pruebas/prueba_aplicaciones.py              (modo reto)
    python pruebas/prueba_aplicaciones.py hmac         (modo HMAC)

Variables opcionales: PRUEBAS_DB_USER / PRUEBAS_DB_PASSWORD (root/root), PRUEBAS_DB_PORT (3306).
Comprueba la parte que hizo Jordi:
  1. con un código válido se crea la sesión de aplicación por 4 horas
  2. con un código inválido no se crea sesión
  3. al reintegrarse se obtiene y verifica nuevamente el código
"""
import base64
import os
import secrets
import shutil
import sys
import tempfile
import time
from pathlib import Path

SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC))

MODO = sys.argv[1] if len(sys.argv) > 1 else 'reto'
SUFIJO = secrets.token_hex(6)
TEMPORAL = Path(tempfile.mkdtemp(prefix='prueba_aplicaciones_'))
os.environ.update({
    'IOT2_PRUEBAS': '1',
    'DB_NAME': f'iot2_pruebas_{SUFIJO}',
    'DB_MOTOR': os.getenv('PRUEBAS_DB_MOTOR', 'mariadb'),
    'DB_HOST': '127.0.0.1',
    'DB_PORT': os.getenv('PRUEBAS_DB_PORT', '3306'),
    'DB_USER': os.getenv('PRUEBAS_DB_USER', 'root'),
    'DB_PASSWORD': os.getenv('PRUEBAS_DB_PASSWORD', 'root'),
    'LLAVE_MAESTRA': base64.b64encode(secrets.token_bytes(32)).decode(),
    'REDIS_URL': 'redis://127.0.0.1:6379/0',
    'REDIS_PREFIJO': f'iot2prueba{SUFIJO}:',
    'AUTENTICACION_MODO': MODO,
    'IOT_CLIENTE_DIR': str(TEMPORAL / 'llaves'),
    'IOT_LOG_DIR': str(TEMPORAL / 'logs'),
    'CORREO_MODO': 'archivo',
    # La prueba comprueba los valores por omisión aunque el .env tenga otros (p. ej. sesión corta para demostrar).
    'MINUTOS_SESION_APLICACION': '240', 'MINUTOS_SESION': '30',
})

import pymysql  # noqa: E402

resultados = []


def comprobar(nombre, condicion, detalle=''):
    resultados.append(bool(condicion))
    print(('  OK   ' if condicion else '  FALLA ') + nombre + (f'  ({detalle})' if detalle and not condicion else ''))


def crear_base():
    conexion = pymysql.connect(host='127.0.0.1', port=int(os.environ['DB_PORT']), user=os.environ['DB_USER'],
                               password=os.environ['DB_PASSWORD'],
                               client_flag=pymysql.constants.CLIENT.MULTI_STATEMENTS, autocommit=True)
    with conexion.cursor() as cur:
        cur.execute(f"CREATE DATABASE `{os.environ['DB_NAME']}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
        cur.execute(f"USE `{os.environ['DB_NAME']}`")
        # iot2.sql trae CREATE DATABASE iot2 / USE iot2: se quitan para no tocar la base real.
        lineas = [l for l in (SRC / 'iot2.sql').read_text(encoding='utf-8').splitlines()
                  if not l.lstrip().upper().startswith(('CREATE DATABASE', 'USE '))]
        if any('`iot2`' in l for l in lineas):
            raise RuntimeError('iot2.sql menciona la base iot2; la prueba no lo ejecuta.')
        cur.execute('\n'.join(lineas))
        while cur.nextset():
            pass
    conexion.close()


def borrar_base():
    conexion = pymysql.connect(host='127.0.0.1', port=int(os.environ['DB_PORT']), user=os.environ['DB_USER'],
                               password=os.environ['DB_PASSWORD'], autocommit=True)
    with conexion.cursor() as cur:
        cur.execute(f"DROP DATABASE IF EXISTS `{os.environ['DB_NAME']}`")
    conexion.close()


def main():
    crear_base()
    from fastapi.testclient import TestClient
    from cliente.cliente_autenticacion import ClienteAutenticacion, ErrorAutenticacion, requisitos_aplicacion
    from controllers.registro_controller import RegistroEntidades
    from db.mysql.repositorio import RepositorioIdentidades
    from db.redis import redis_repository as cache
    from db.redis import session_repository
    from db.redis.connection import redis_client
    from db.sql import obtener_sessionmaker
    from herramientas.despliegue import Despliegue
    from schemas.identidad import RegistroAplicacion, RegistroMaster
    from seguridad import codigo_aplicacion
    from seguridad.almacen_llaves import AlmacenLlaves
    from seguridad.sesiones import RepositorioSesiones
    import verificador_aplicaciones
    from index import app, servidor

    master_datos = RegistroMaster(nombre='Master', apellido='Pruebas', usuario='master',
                                  correo='master@correo.com', contrasena='ClaveMaster#2026')
    Despliegue().ejecutar(master_datos)
    with obtener_sessionmaker()() as db:
        master = RepositorioIdentidades(db).buscar_persona('administrador', 'master@correo.com')
        app_publica = RegistroEntidades.aplicacion(
            RegistroAplicacion(nombre='Front admin', tipo_app='admin', origen_cors='http://localhost:5000'), db, master)
    id_app = app_publica['id_pub']
    identidad = AlmacenLlaves('aplicacion').cargar(str(id_app))

    # cuenta cuántas veces lo llama el backend y qué devolvió.
    llamadas = []
    original = verificador_aplicaciones.verificar

    def espia(id_aplicacion, codigo):
        resultado = original(id_aplicacion, codigo)
        llamadas.append(resultado)
        return resultado
    verificador_aplicaciones.verificar = espia

    def referencia():
        return cache.obtener_valor(RepositorioSesiones.referencia_cliente(
            type('E', (), {'tipo': 'aplicacion', 'id_pub': id_app})()))

    with TestClient(app) as http:
        print(f'\n== Modo {MODO}: aplicación {id_app} registrada por el máster')
        comprobar('la aplicación quedó activa y con llave', app_publica['activo'] and identidad is not None)

        print('\n1. Código válido -> sesión de aplicación por 4 horas')
        pedidos = []
        requisitos = requisitos_aplicacion(identidad)

        def obtener_requisitos():
            pedidos.append(time.time())
            return requisitos()
        cliente = ClienteAutenticacion(http, 'aplicacion', identidad, obtener_requisitos=obtener_requisitos)
        sesion = cliente.iniciar_sesion()
        ttl = redis_client.ttl(session_repository._clave(sesion['id_sesion']))
        comprobar('el backend llamó a verificar y devolvió True', llamadas == [True], llamadas)
        comprobar('la sesión es de tipo aplicacion', sesion['tipo'] == 'aplicacion')
        comprobar('expira en 4 horas', abs(sesion['expira'] - time.time() - 4 * 3600) <= 5, sesion['expira'] - time.time())
        comprobar('Redis guarda la sesión 4 horas', 4 * 3600 - 10 <= ttl <= 4 * 3600, ttl)
        actual = cliente.peticion('sesion_actual')
        comprobar('una petición cifrada con esa sesión funciona',
                  actual['ok'] and actual['resultado']['tipo'] == 'aplicacion', actual)

        print('\n2. Código inválido -> no se crea sesión')
        servidor.limite.intentos.clear()
        llave_falsa = secrets.token_bytes(32)
        invalidos = {
            'código con otra llave': lambda: {'codigo_verificacion': codigo_aplicacion.generar(llave_falsa, id_app)},
            'código vencido (10 min)': lambda: {'codigo_verificacion': codigo_aplicacion.generar(
                base64.b64decode(identidad['llave']), id_app, ahora=time.time() - 600)},
            'texto que no es código': lambda: {'codigo_verificacion': 'hola'},
            'sin código': lambda: {},
        }
        repetido = requisitos()
        invalidos['código repetido (ya usado)'] = lambda: repetido
        ClienteAutenticacion(http, 'aplicacion', identidad, obtener_requisitos=lambda: repetido).iniciar_sesion()
        antes = referencia()
        for nombre, funcion in invalidos.items():
            otro = ClienteAutenticacion(http, 'aplicacion', identidad, obtener_requisitos=funcion)
            try:
                otro.iniciar_sesion()
                comprobar(f'{nombre}: rechazado', False, 'se creó sesión')
            except ErrorAutenticacion as error:
                comprobar(f'{nombre}: rechazado con 401', error.estado == 401, error)
            comprobar(f'{nombre}: no hay sesión nueva', otro.sesion is None)
        comprobar('la sesión vigente no cambió', referencia() is not None and referencia() == antes)

        print('\n3. Reintegración -> se pide y se verifica otra vez el código')
        servidor.limite.intentos.clear()
        cliente = ClienteAutenticacion(http, 'aplicacion', identidad, obtener_requisitos=obtener_requisitos)
        cliente.iniciar_sesion()
        pedidos.clear()
        llamadas.clear()
        anterior = cliente.sesion['id_sesion']
        # Simula que la sesión venció en el servidor.
        RepositorioSesiones().cerrar(anterior, {'tipo_cuenta': 'aplicacion', 'id_pub': id_app})
        eco = cliente.peticion('eco', {'hola': 'mundo'})
        comprobar('se volvió a pedir el código (obtener_requisitos)', len(pedidos) == 1, len(pedidos))
        comprobar('el backend lo verificó otra vez (True)', llamadas == [True], llamadas)
        comprobar('hay una sesión nueva', cliente.sesion['id_sesion'] != anterior)
        comprobar('la petición se completó tras reintegrarse', eco['ok'] and eco['resultado'] == {'hola': 'mundo'}, eco)
        RepositorioSesiones().cerrar(cliente.sesion['id_sesion'], {'tipo_cuenta': 'aplicacion', 'id_pub': id_app})
        cliente.obtener_requisitos = lambda: {'codigo_verificacion': codigo_aplicacion.generar(llave_falsa, id_app)}
        try:
            cliente.peticion('eco', {})
            comprobar('reintegración con código inválido: rechazada', False, 'se aceptó')
        except ErrorAutenticacion as error:
            comprobar('reintegración con código inválido: rechazada con 401', error.estado == 401, error)

        print('\n4. Lo demás sigue igual')
        servidor.limite.intentos.clear()
        identidad_master = AlmacenLlaves('administrador').cargar('master@correo.com')
        cliente_master = ClienteAutenticacion(http, 'administrador', identidad_master, contrasena='ClaveMaster#2026')
        sesion_master = cliente_master.iniciar_sesion()
        comprobar('el máster inicia sesión sin código y su sesión dura 30 min',
                  abs(sesion_master['expira'] - time.time() - 1800) <= 5, sesion_master['expira'] - time.time())
        try:
            ClienteAutenticacion(http, 'administrador', identidad_master, contrasena='ClaveMaster#2026',
                                 obtener_requisitos=requisitos).iniciar_sesion()
            comprobar('un administrador con codigo_verificacion es rechazado', False, 'se aceptó')
        except ErrorAutenticacion as error:
            comprobar('un administrador con codigo_verificacion es rechazado', error.estado == 401, error)
        sin_app = ClienteAutenticacion(http, 'aplicacion', {'id_cliente': 1234, 'llave': identidad['llave']},
                                       obtener_requisitos=requisitos)
        try:
            sin_app.iniciar_sesion()
            comprobar('una aplicación que no existe es rechazada', False, 'se aceptó')
        except ErrorAutenticacion as error:
            comprobar('una aplicación que no existe es rechazada', error.estado in (401, 404), error)

    verificador_aplicaciones.verificar = original
    for clave in redis_client.scan_iter(os.environ['REDIS_PREFIJO'] + '*'):
        redis_client.delete(clave)
    # Sesiones y referencias que creó la prueba.
    for clave in redis_client.scan_iter('datos:' + os.environ['REDIS_PREFIJO'] + '*'):
        id_sesion = cache.obtener_valor(clave[len('datos:'):]) if 'cliente:' in clave else None
        if isinstance(id_sesion, str):
            redis_client.delete(session_repository._clave(id_sesion))
        redis_client.delete(clave)


if __name__ == '__main__':
    try:
        main()
    finally:
        borrar_base()
        shutil.rmtree(TEMPORAL, ignore_errors=True)
    total, bien = len(resultados), sum(resultados)
    print(f'\n{bien} de {total} comprobaciones correctas')
    raise SystemExit(0 if total and bien == total else 1)
