"""Cliente de autenticación: inicia sesión, manda peticiones cifradas y se reintegra solo.

Usa el protocolo que ya existe (seguridad.protocolo.Protocolo): login por reto o HMAC, entrega de la
sesión cifrada con la llave de identidad y peticiones cifradas con la llave de sesión.

obtener_requisitos: función sin argumentos que devuelve un dict con datos extra para el login.
Se llama en CADA inicio de sesión (también al reintegrarse). Para aplicaciones usa
requisitos_aplicacion(identidad), que devuelve {'codigo_verificacion': <código nuevo>}.

    from seguridad.almacen_llaves import AlmacenLlaves
    identidad = AlmacenLlaves('aplicacion').cargar(str(id_pub_aplicacion))
    cliente = ClienteAutenticacion(http, 'aplicacion', identidad,
                                   obtener_requisitos=requisitos_aplicacion(identidad))
    cliente.peticion('sesion_actual')

`http` es cualquier objeto con .get(url) y .post(url, json=...) que devuelva .status_code y .json()
(requests.Session, httpx.Client o el TestClient de FastAPI).
"""
import time

from seguridad import codigo_aplicacion
from seguridad.cifrado import decodificar
from seguridad.protocolo import Protocolo

RUTAS = {
    'usuario': ('/api/usuarios', '/login/'),
    'administrador': ('/api/administradores', '/login/'),
    'dispositivo': ('/api/dispositivos', '/autenticar/'),
    'aplicacion': ('/api/aplicaciones', '/login/'),
}


class ErrorAutenticacion(Exception):
    def __init__(self, estado, detalle):
        super().__init__(f'{estado}: {detalle}')
        self.estado = estado
        self.detalle = detalle


def requisitos_aplicacion(identidad):
    """obtener_requisitos para una aplicación: un código de verificación nuevo en cada login."""
    llave = decodificar(identidad['llave'])
    id_aplicacion = identidad['id_cliente']

    def obtener_requisitos():
        return {'codigo_verificacion': codigo_aplicacion.generar(llave, id_aplicacion)}

    return obtener_requisitos


class ClienteAutenticacion:
    def __init__(self, http, tipo, identidad, *, obtener_requisitos=None, contrasena=None, servidor=''):
        if tipo not in RUTAS:
            raise ValueError('Tipo de cliente inválido.')
        self.http = http
        self.tipo = tipo
        self.identidad = identidad
        self.obtener_requisitos = obtener_requisitos
        self.contrasena = contrasena
        self.servidor = servidor.rstrip('/')
        self.sesion = None

    def _url(self, ruta):
        return self.servidor + ruta

    @staticmethod
    def _revisar(respuesta):
        if respuesta.status_code != 200:
            try:
                detalle = respuesta.json().get('detail')
            except ValueError:
                detalle = None
            raise ErrorAutenticacion(respuesta.status_code, detalle)
        return respuesta.json()

    def iniciar_sesion(self):
        base, login = RUTAS[self.tipo]
        configuracion = self._revisar(self.http.get(self._url('/api/autenticacion/configuracion/')))
        reto = None
        if configuracion.get('metodo') == 'reto':
            reto = self._revisar(self.http.post(self._url(base + '/reto/'),
                                                json={'id_cliente': self.identidad['id_cliente']}))
        requisitos = self.obtener_requisitos() if self.obtener_requisitos else None
        if requisitos is not None and not isinstance(requisitos, dict):
            raise ValueError('obtener_requisitos debe devolver un diccionario.')
        paquete = Protocolo.login(self.identidad, self.tipo, configuracion, self.contrasena, reto, requisitos)
        respuesta = self._revisar(self.http.post(self._url(base + login), json=paquete))
        self.sesion = Protocolo.descifrar_sesion(respuesta, self.identidad, self.tipo)
        return self.sesion

    def reintegrar(self):
        """Vuelve a iniciar sesión (y con ello pide y verifica un código nuevo)."""
        self.sesion = None
        return self.iniciar_sesion()

    def peticion(self, accion, datos=None, *, reintegrar=True):
        if self.sesion is None or self.sesion['expira'] <= time.time():
            self.iniciar_sesion()
        paquete, contador = Protocolo.construir_peticion(self.sesion, accion, datos)
        respuesta = self.http.post(self._url('/api/comunicacion/'), json=paquete)
        if respuesta.status_code == 401 and reintegrar:
            # La sesión venció o la cerró el servidor: se reintegra una vez y repite la petición.
            self.reintegrar()
            return self.peticion(accion, datos, reintegrar=False)
        return Protocolo.descifrar_respuesta(self._revisar(respuesta), self.sesion, contador)
