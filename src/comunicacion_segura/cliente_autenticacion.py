"""Cliente Python común para las cuatro entidades; llama al protocolo existente."""
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from seguridad.protocolo import Protocolo


class ErrorRespuestaAPI(Exception):
    def __init__(self, codigo):
        self.codigo = codigo
        super().__init__(f'El servidor rechazó la petición: HTTP {codigo}.')


class ClienteAutenticacion:
    rutas = {'usuario': 'usuarios', 'administrador': 'administradores',
             'dispositivo': 'dispositivos', 'aplicacion': 'aplicaciones'}

    def __init__(self, url, tipo, identidad, *, id_app=None,
                 obtener_requisitos=None, solicitar=None):
        self.url = url.rstrip('/')
        self.tipo = tipo
        self.identidad = dict(identidad)
        self.id_app = id_app
        # La función se llama en CADA login; no se conserva el código externo.
        self.obtener_requisitos = obtener_requisitos
        self.solicitar = solicitar if solicitar is not None else self._solicitar_http
        if tipo not in self.rutas:
            raise ValueError('Tipo de entidad inválido.')
        if tipo != 'dispositivo' and id_app is None:
            raise ValueError('Indica el ID público de la aplicación en id_app.')

    def _solicitar_http(self, metodo, ruta, datos=None):
        cuerpo = None if datos is None else json.dumps(datos).encode('utf-8')
        peticion = Request(self.url + ruta, data=cuerpo, method=metodo,
                           headers={'Content-Type': 'application/json'})
        try:
            with urlopen(peticion, timeout=10) as respuesta:
                return json.load(respuesta)
        except HTTPError as error:
            codigo = error.code
            error.close()
            raise ErrorRespuestaAPI(codigo) from None

    def iniciar_sesion(self):
        # Vuelve a consultar modo/época y pide un reto nuevo cuando corresponde.
        configuracion = self.solicitar('GET', '/api/autenticacion/configuracion/')
        raiz = '/api/' + self.rutas[self.tipo]
        reto = None
        if configuracion['metodo'] == 'reto':
            reto = self.solicitar('POST', raiz + '/reto/',
                                 {'id_cliente': self.identidad['id_cliente']})
        requisitos = self.obtener_requisitos() if self.obtener_requisitos is not None else {}
        if self.tipo in ('usuario', 'administrador'):
            if not requisitos.get('contrasena'):
                raise ValueError('El cliente necesita obtener las credenciales de la persona.')
        elif self.tipo == 'aplicacion' and not requisitos.get('codigo_verificacion'):
            raise ValueError('Falta obtener el código del proceso externo de aplicaciones.')
        # Protocolo.login genera el nonce/HMAC y cifra con la llave de identidad.
        paquete = Protocolo.login(self.identidad, self.tipo, configuracion, reto=reto,
                                  id_app=self.id_app, **requisitos)
        ruta = '/autenticar/' if self.tipo in ('dispositivo', 'aplicacion') else '/login/'
        respuesta = self.solicitar('POST', raiz + ruta, paquete)
        return Protocolo.descifrar_sesion(respuesta, self.identidad, self.tipo, id_app=self.id_app)

    def enviar(self, sesion, accion, datos=None):
        # Utiliza el ID en el cuerpo; no necesita una cookie de navegador.
        paquete, contador = Protocolo.construir_peticion(sesion, accion, datos)
        ruta = '/api/sesiones/cerrar' if accion == 'salir' else '/api/comunicacion/'
        respuesta = self.solicitar('POST', ruta, paquete)
        return Protocolo.descifrar_respuesta(respuesta, sesion, contador)

    def revocar_sesion(self, sesion):
        # Confirma el cierre o que el servidor ya no admite esa sesión.
        try:
            self.enviar(sesion, 'salir')
        except ErrorRespuestaAPI as error:
            if error.codigo != 401:
                raise

    def mantener_sesion(self, *, al_error=None):
        # El cliente debe usar este objeto para enviar y cerrar sus peticiones.
        from .sesion_automatica import SesionAutomatica
        administrador = SesionAutomatica(self, al_error=al_error)
        administrador.iniciar()
        return administrador
