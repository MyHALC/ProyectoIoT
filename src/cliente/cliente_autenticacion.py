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
            reto = self._revisar(self.http.post(
                self._url(base + '/reto/'), json={'id_cliente': self.identidad['id_cliente']}
            ))
        requisitos = self.obtener_requisitos() if self.obtener_requisitos else None
        if requisitos is not None and not isinstance(requisitos, dict):
            raise ValueError('obtener_requisitos debe devolver un diccionario.')
        paquete = Protocolo.login(self.identidad, self.tipo, configuracion, self.contrasena, reto, requisitos)
        respuesta = self._revisar(self.http.post(self._url(base + login), json=paquete))
        self.sesion = Protocolo.descifrar_sesion(respuesta, self.identidad, self.tipo)
        return self.sesion

    def reintegrar(self):
        self.sesion = None
        return self.iniciar_sesion()

    def peticion(self, accion, datos=None, *, reintegrar=True):
        if self.sesion is None or self.sesion['expira'] <= time.time():
            self.iniciar_sesion()
        paquete, contador = Protocolo.construir_peticion(self.sesion, accion, datos)
        respuesta = self.http.post(self._url('/api/comunicacion/'), json=paquete)
        if respuesta.status_code == 401 and reintegrar:
            self.reintegrar()
            return self.peticion(accion, datos, reintegrar=False)
        return Protocolo.descifrar_respuesta(self._revisar(respuesta), self.sesion, contador)
