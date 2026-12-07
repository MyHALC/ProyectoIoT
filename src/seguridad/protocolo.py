import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from seguridad.cifrado import cifrar, descifrar, decodificar
from comunicacion_segura import com_segura

_contador_lock = threading.Lock()
_ultimo_contador = 0
_AAD_IDENTIDAD = object()


def _nuevo_contador():
    global _ultimo_contador
    # Usa nanosegundos y garantiza avance entre llamadas de este proceso.
    with _contador_lock:
        _ultimo_contador = max(time.time_ns(), _ultimo_contador + 1)
        return _ultimo_contador


class Protocolo:
    servidor = 'iot-hogar-local-v1'
    tipos = {'usuario', 'administrador', 'dispositivo', 'aplicacion'}

    @staticmethod
    def json(datos):
        return json.dumps(datos, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('utf-8')

    @staticmethod
    def base64(datos):
        return base64.b64encode(datos).decode('ascii')

    @classmethod
    def paquete(cls, datos, llave, *, aad=_AAD_IDENTIDAD, **identificador):
        plano, iv = com_segura.preparar_datos(datos)
        if aad is _AAD_IDENTIDAD:
            aad = str(datos['id_cliente']).encode('ascii')
        cuerpo = cifrar(llave, plano, iv, aad)
        return {**identificador, **com_segura.armar_body(cuerpo, iv)}

    @classmethod
    def abrir(cls, paquete, llave, id_cliente=None, *, aad=_AAD_IDENTIDAD):
        iv = base64.b64decode(paquete['iv'], validate=True)
        if len(iv) != 12:
            raise ValueError('IV inválido.')
        publico = id_cliente if id_cliente is not None else paquete.get('id_cliente')
        if aad is _AAD_IDENTIDAD:
            if publico is None:
                raise ValueError('Falta el identificador para comprobar el AAD.')
            aad = str(publico).encode('ascii')
        return cls.leer_json(descifrar(llave, base64.b64decode(paquete['pl_c'], validate=True), iv, aad))

    @staticmethod
    def leer_json(cuerpo):
        datos = json.loads(cuerpo)
        if not isinstance(datos, dict):
            raise ValueError('Se requiere un objeto JSON.')
        return datos

    @classmethod
    def firma(cls, llave, tipo, mensaje):
        if tipo not in cls.tipos:
            raise ValueError('Tipo de identidad inválido.')
        info = cls.json(['IoT-Hogar/auth-hmac/v3', cls.servidor, tipo])
        llave_hmac = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(llave)
        return hmac.digest(llave_hmac, cls.json(mensaje), hashlib.sha256).hex()

    @classmethod
    def login(cls, identidad, tipo, config, contrasena=None, reto=None, *, id_app=None, codigo_verificacion=None):
        if config.get('servidor') != cls.servidor or config.get('version') != 3 or config.get('metodo') not in ('reto', 'hmac'):
            raise ValueError('Configuración de autenticación incompatible.')
        publico = identidad['id_cliente']
        llave = decodificar(identidad['llave'])
        modo = config['metodo']
        datos = {'proposito': 'login', 'servidor': cls.servidor, 'id_cliente': publico, 'tipo': tipo, 'metodo': modo}
        if tipo != 'dispositivo':
            if id_app is None:
                raise ValueError('Indica el ID público de la aplicación en id_app.')
            datos['id_app'] = str(id_app)
        if codigo_verificacion is not None:
            datos['codigo_verificacion'] = codigo_verificacion
        if contrasena is not None:
            datos['contrasena'] = contrasena
        if modo == 'reto':
            if (not reto or reto['id_cliente'] != publico or reto['tipo'] != tipo or
                    reto['servidor'] != cls.servidor or reto['expira'] <= time.time()):
                raise ValueError('El reto no corresponde a esta identidad.')
            datos['reto'] = reto
        else:
            datos.update(nonce=secrets.token_hex(32), emitida=int(time.time()), epoca=config['epoca'])
            datos['firma'] = cls.firma(llave, tipo, datos)
        aad = None if tipo == 'dispositivo' else str(id_app).encode('ascii')
        paquete = cls.paquete(datos, llave, aad=aad, id_cliente=publico)
        if tipo != 'dispositivo':
            paquete['id_app'] = str(id_app)
        return paquete

    @classmethod
    def descifrar_sesion(cls, respuesta, identidad, tipo, *, id_app=None):
        # Abre la entrega con la llave de identidad para recuperar la sesión.
        aad = None if tipo == 'dispositivo' else str(id_app).encode('ascii')
        datos = cls.abrir(respuesta, decodificar(identidad['llave']), identidad['id_cliente'], aad=aad)
        # Comprueba dueño, tipo, servidor, propósito y vencimiento de la entrega.
        if (datos['proposito'] != 'inicio-sesion' or datos['id_cliente'] != identidad['id_cliente']
                or datos['tipo'] != tipo or datos['servidor'] != cls.servidor or datos['expira'] <= time.time()):
            raise ValueError('Respuesta de sesión inválida.')
        # Exige una llave de sesión válida de 32 bytes en Base64.
        decodificar(datos['llave_sesion'])
        # Devuelve los datos que el cliente usará en las siguientes operaciones.
        return datos

    @classmethod
    def construir_peticion(cls, sesion, accion, datos=None):
        # Una sesión vencida solo puede intentar cerrar su registro; el servidor valida.
        if sesion['expira'] <= time.time() and accion != 'salir':
            raise ValueError('Sesión vencida.')
        # Genera un contador creciente para que Redis no acumule IDs de mensajes.
        contador_peticion = _nuevo_contador()
        # Prepara la operación y los datos que el servidor reconstruirá.
        plano = {'proposito': 'comunicacion', 'direccion': 'peticion', 'servidor': cls.servidor,
                 'id_cliente': sesion['id_cliente'], 'tipo': sesion['tipo'], 'id_sesion': sesion['id_sesion'],
                 'emitida': int(time.time()), 'contador_peticion': contador_peticion,
                 'accion': accion, 'datos': datos or {}}
        # Cifra con la llave de sesión; solo deja su ID fuera del contenido.
        return cls.paquete(plano, decodificar(sesion['llave_sesion']), aad=None, id_sesion=sesion['id_sesion']), contador_peticion

    @classmethod
    def descifrar_respuesta(cls, respuesta, sesion, contador_peticion):
        # Abre el resultado con la llave de sesión conservada por el cliente.
        datos = cls.abrir(respuesta, decodificar(sesion['llave_sesion']), sesion['id_cliente'], aad=None)
        # Comprueba que la respuesta corresponda a esta sesión y a este mensaje.
        if (datos['proposito'] != 'comunicacion' or datos['direccion'] != 'respuesta'
                or datos['servidor'] != cls.servidor or datos['id_sesion'] != sesion['id_sesion']
                or datos['id_cliente'] != sesion['id_cliente'] or datos['tipo'] != sesion['tipo']
                or datos['contador_peticion'] != contador_peticion):
            raise ValueError('La respuesta no corresponde a la petición.')
        # Devuelve el resultado después de validar su correspondencia.
        return datos
