# Genera identificadores y llaves impredecibles.
import secrets
import time
# Centraliza duración, prefijo de Redis y nombre del servidor.
from config import config
# Delega las operaciones de Redis en nuestra ampliación del módulo de BD.
from db.redis import sesiones_redis as modulo_sesiones
from seguridad.cifrado import decodificar
from seguridad.protocolo import Protocolo


class RepositorioSesiones:
    # Gestiona sesiones de identidades cuya autenticación ya fue aprobada.

    # Obtiene el nombre que vincula al cliente con su sesión vigente.
    @staticmethod
    def referencia_cliente(entidad):
        return modulo_sesiones.referencia_cliente(entidad.tipo, entidad.id_pub)

    def crear(self, entidad):
        # Genera un ID nuevo de 32 caracteres para este inicio de sesión.
        id_sesion = secrets.token_urlsafe(32)
        # Genera los 32 bytes de la llave de esta sesión.
        llave_sesion = secrets.token_bytes(32)
        # Calcula la fecha límite usando la duración configurada en segundos.
        expira = int(time.time()) + config.ttl
        # Redis conserva la llave sin cifrar; Base64 solo la representa como texto.
        llave_texto = Protocolo.base64(llave_sesion)
        # Guarda los datos y reemplaza la sesión anterior antes de entregar la nueva.
        modulo_sesiones.guardar_sesion(
            entidad.tipo, entidad.id_pub, id_sesion, llave_texto, expira, config.ttl)
        # La entrega solo incluye datos que el cliente necesita y el controlador la cifra.
        return {
            # El cliente usará este ID para identificar sus peticiones.
            'id_sesion': id_sesion,
            # Esta llave viaja dentro de la entrega que cifra el controlador.
            'llave_sesion': llave_texto,
            # Vincula la sesión al ID público de la identidad autenticada.
            'id_cliente': entidad.id_pub,
            'tipo': entidad.tipo,
            # Permite al cliente comprobar hasta cuándo puede usar la sesión.
            'expira': expira, #quitar lo que es filtracion de info
            # Distingue esta entrega de los mensajes de comunicación.
            'proposito': 'inicio-sesion',
            'servidor': config.servidor,
        }

    @staticmethod
    def obtener(id_sesion):
        # Consulta el registro; el módulo ya comprueba TTL y época.
        registro = modulo_sesiones.obtener_sesion(id_sesion)
        if not registro:
            return None
        # Calcula la referencia usando el dueño registrado en Redis.
        referencia = modulo_sesiones.referencia_cliente(registro['tipo_cuenta'], registro['id_pub'])
        # Retira una sesión cuya fecha límite ya pasó.
        if registro['expira'] <= time.time():
            modulo_sesiones.cerrar_sesion(id_sesion, referencia)
            return None
        # Rechaza una sesión que fue reemplazada por otro inicio.
        if not modulo_sesiones.es_sesion_actual(id_sesion, referencia):
            return None
        return registro

    def validar_sesion(self, id_sesion: str, llave_sesion: str) -> bool:
        # Comprueba el ID vigente y su llave en Base64, tal como se entrega al cliente.
        # Exige texto para el ID y la llave recibidos.
        if not isinstance(id_sesion, str) or not isinstance(llave_sesion, str):
            return False
        try:
            # Comprueba primero que el ID corresponda a una sesión vigente.
            registro = self.obtener(id_sesion)
            if registro is None:
                return False
            # Convierte la llave recibida de Base64 a 32 bytes.
            recibida = decodificar(llave_sesion)
            # Recupera los 32 bytes guardados sin cifrar en Redis.
            guardada = decodificar(registro['llave_sesion'])
            # Compara las llaves sin detenerse en el primer byte diferente.
            return secrets.compare_digest(recibida, guardada)
        # Una llave mal formada o un campo ausente produce False.
        except (ValueError, TypeError, KeyError):
            return False

    # Guarda solo el contador más alto, no un registro creciente de mensajes.
    @staticmethod
    def registrar_peticion(id_sesion, contador_peticion):
        # Devuelve 1 si avanza, 0 si se repite o llega atrasado y -1 si no se acepta.
        return modulo_sesiones.registrar_peticion(id_sesion, contador_peticion)

    # Retira esta sesión y sus referencias mediante el módulo de BD.
    @staticmethod
    def cerrar(id_sesion, registro):
        # Calcula la referencia usando el dueño registrado en Redis.
        referencia = modulo_sesiones.referencia_cliente(registro['tipo_cuenta'], registro['id_pub'])
        modulo_sesiones.cerrar_sesion(id_sesion, referencia)

    # Revoca la sesión vigente de una identidad, sin necesitar su ID de sesión.
    def invalidar(self, entidad):
        modulo_sesiones.invalidar_sesion(self.referencia_cliente(entidad))

    @staticmethod
    def revocar_caducadas():
        # Limpia referencias vencidas; Redis también aplica su TTL automáticamente.
        # Limita la limpieza a las referencias de esta instalación.
        return modulo_sesiones.revocar_caducadas(config.prefijo)
