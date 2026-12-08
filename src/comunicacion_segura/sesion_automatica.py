"""Reautenticación al vencer: el proceso cliente debe permanecer en ejecución."""
from threading import RLock, Timer
from time import time
from .cliente_autenticacion import ErrorRespuestaAPI


class SesionAutomatica:
    def __init__(self, cliente, *, al_error=None):
        self.cliente = cliente
        self.al_error = al_error
        self.ultimo_error = None
        self._sesion = None
        self._temporizador = None
        self._activa = False
        self._generacion = 0
        self._lock = RLock()

    def iniciar(self):
        return self.reintegrar_sesion()

    def reintegrar_sesion(self, generacion_esperada=None):
        # Punto común para usuario, administrador, dispositivo y aplicación.
        # Reutiliza el login; el servidor crea la nueva sesión solo si lo aprueba.
        return self._renovar(generacion_esperada)

    def _renovar(self, generacion_esperada=None):
        # Primero revoca la anterior; solo después intenta una autenticación nueva.
        with self._lock:
            if generacion_esperada is not None and (
                    not self._activa or generacion_esperada != self._generacion):
                return None
            anterior = self._sesion
            self._sesion = None
            if self._temporizador is not None:
                self._temporizador.cancel()
                self._temporizador = None
            self._generacion += 1
            self._activa = True
            self.ultimo_error = None
            generacion = self._generacion
        try:
            if anterior is not None:
                self.cliente.revocar_sesion(anterior)
            with self._lock:
                if not self._activa or generacion != self._generacion:
                    return None
            return self._autenticar(generacion)
        except Exception as error:
            self._fallar(error, generacion)
            raise

    def _autenticar(self, generacion):
        # Ejecuta el mismo login completo; no renueva el TTL de un token vencido.
        sesion = self.cliente.iniciar_sesion()
        espera = sesion['expira'] - time()
        if espera <= 0:
            raise ValueError('El servidor devolvió una sesión ya vencida.')
        with self._lock:
            vigente = self._activa and generacion == self._generacion
            if vigente:
                self._sesion = dict(sesion)
                temporizador = Timer(espera, self._vencer, args=(generacion,))
                temporizador.daemon = True
                self._temporizador = temporizador
                temporizador.start()
        if not vigente:
            # Si se cerró mientras el login estaba en curso, retira la sesión tardía.
            try:
                self.cliente.revocar_sesion(sesion)
            except Exception:
                pass  # La sesión temporal también tiene vencimiento en el servidor.
            return None
        return dict(sesion)

    def _vencer(self, generacion):
        try:
            self.reintegrar_sesion(generacion)
        except Exception:
            # _renovar ya dejó el error disponible y no restaura la sesión anterior.
            pass

    def _fallar(self, error, generacion):
        with self._lock:
            if generacion != self._generacion:
                return
            self._activa = False
            self._sesion = None
            self.ultimo_error = error
            self._generacion += 1
        # No hace intentos infinitos si faltan credenciales o el código externo.
        if self.al_error is not None:
            self.al_error(error)

    def obtener(self):
        with self._lock:
            if self._sesion is None:
                return None
            if self._sesion['expira'] > time():
                return dict(self._sesion)
            generacion = self._generacion
        # También cubre una petición que llega justo antes de que despierte el timer.
        self._vencer(generacion)
        with self._lock:
            return dict(self._sesion) if self._sesion is not None else None

    def enviar(self, accion, datos=None):
        if accion == 'salir':
            return self.cerrar()
        sesion = self.obtener()
        if sesion is None:
            raise RuntimeError('No hay sesión disponible; revisa el resultado del login.')
        try:
            return self.cliente.enviar(sesion, accion, datos)
        except ErrorRespuestaAPI as error:
            if error.codigo == 401:
                with self._lock:
                    actual = self._sesion is not None and self._sesion['id_sesion'] == sesion['id_sesion']
                    generacion = self._generacion
                if actual:
                    self.reintegrar_sesion(generacion)
                # No repite automáticamente una operación de negocio que pudo ejecutarse.
            raise

    def detener(self):
        # Cancela también el timer para que salir o revocar no reactive el cliente.
        with self._lock:
            anterior = self._sesion
            self._activa = False
            self._sesion = None
            self._generacion += 1
            if self._temporizador is not None:
                self._temporizador.cancel()
                self._temporizador = None
            return dict(anterior) if anterior is not None else None

    def cerrar(self):
        anterior = self.detener()
        if anterior is not None:
            return self.cliente.revocar_sesion(anterior)
        return None
