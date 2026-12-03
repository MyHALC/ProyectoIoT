# Sesiones cifradas del proyecto; el módulo del RAR se conserva intacto.
import time
# Detecta cambios concurrentes en una clave vigilada con WATCH.
from redis.exceptions import WatchError
from config import config
from db.redis import session_repository as original


# Reutiliza la conexión Redis del módulo original.
redis_client = original.redis_client
# Reutiliza el nombre de hash que calcula el módulo original.
_clave = original._clave


def id_arranque_redis(cliente=None):
    # Redis genera un run_id diferente en cada arranque.
    # Usa la conexión recibida o la conexión compartida.
    conexion = redis_client if cliente is None else cliente
    # Obtiene el identificador de arranque que usamos como época.
    return conexion.info('server')['run_id']


def referencia_cliente(tipo_cuenta, id_pub):
    # Distingue cada referencia por instalación, tipo e ID público.
    return f'{config.prefijo}cliente:{tipo_cuenta}:{id_pub}'


def guardar_sesion(tipo_cuenta, id_pub, session_id, llave_sesion, expira, ttl):
    # Guarda la sesión con su época y reemplaza la anterior en una transacción.
    # Exige un tipo admitido, un dueño válido y una duración positiva.
    if tipo_cuenta not in ('usuario', 'administrador', 'dispositivo') or id_pub <= 0 or ttl <= 0:
        raise ValueError('Tipo, identidad o duración de sesión no válidos.')
    # Prepara los campos que guardaremos; la llave ya llega en Base64.
    datos = {'tipo_cuenta': tipo_cuenta, 'id_pub': str(id_pub),
             'llave_sesion': llave_sesion, 'expira': expira}
    # Calcula dónde se guarda el ID vigente de este cliente.
    referencia = referencia_cliente(tipo_cuenta, id_pub)
    # Limita los reintentos si otras peticiones modifican la referencia.
    for _ in range(8):
        # Agrupa los comandos y libera la conexión al salir del bloque.
        with redis_client.pipeline() as pipe:
            try:
                # Vigila cambios antes de leer y decidir sobre la sesión vigente.
                pipe.watch(referencia)
                # Vincula el registro al arranque de Redis observado en esta conexión.
                datos['epoca'] = id_arranque_redis(pipe)
                # Lee el ID de la sesión anterior, si existe.
                anterior = pipe.get(referencia)
                # Prepara los siguientes comandos para aplicarlos juntos con EXEC.
                pipe.multi()
                if anterior:
                    # Prepara el borrado de la sesión anterior y sus marcas.
                    eliminar_sesion(anterior, pipeline=pipe)
                # Prepara el guardado del hash con los cinco campos de sesión.
                pipe.hset(_clave(session_id), mapping=datos)
                # Prepara el vencimiento del hash en segundos.
                pipe.expire(_clave(session_id), ttl)
                # Prepara la referencia nueva con el mismo vencimiento de la sesión.
                pipe.set(referencia, session_id, ex=ttl)
                # Aplica juntos los cambios preparados; WATCH puede impedir la confirmación.
                pipe.execute()
                return session_id
            # Otra petición cambió la clave vigilada; este intento no se confirmó.
            except WatchError:
                continue
    raise RuntimeError('Hay otros inicios de sesión simultáneos. Intenta de nuevo.')


def obtener_sesion(session_id):
    # Recupera los campos del hash; Redis puede haberlo eliminado por TTL.
    datos = redis_client.hgetall(_clave(session_id))
    if not datos:
        return None
    # Rechaza registros que pertenecen a otro arranque de Redis.
    if datos.get('epoca') != id_arranque_redis():
        return None
    try:
        tipo = datos['tipo_cuenta']
        if tipo == 'dispositivo':
            # El módulo original rechaza este tipo, por eso se resuelve aquí.
            # Convierte a entero el ID público guardado como texto.
            publico = int(datos['id_pub'])
            # Consulta los segundos de vida restantes sin renovarlos.
            restante = redis_client.ttl(_clave(session_id))
        else:
            # Reutiliza la consulta original para usuarios y administradores.
            basicos = original.obtener_sesion(session_id)
            if basicos is None:
                return None
            publico = basicos['id_pub']
            restante = basicos['segundos_restantes']
        # Rechaza una identidad inválida o un TTL que ya no es positivo.
        if publico <= 0 or restante <= 0:
            return None
        # Devuelve el registro integrado; la época queda como control interno.
        return {'tipo_cuenta': tipo, 'id_pub': publico,
                'llave_sesion': datos['llave_sesion'], 'expira': int(datos['expira']),
                'segundos_restantes': restante}
    # Un registro incompleto o mal formado no se acepta como sesión.
    except (KeyError, TypeError, ValueError):
        return None


# Retira el hash y las marcas, directamente o en la transacción recibida.
def eliminar_sesion(session_id, *, pipeline=None):
    clave = _clave(session_id)
    if pipeline is None:
        # Reutiliza el borrado directo del módulo original.
        original.eliminar_sesion(session_id)
        # Retira los IDs de mensajes usados por la sesión eliminada.
        redis_client.delete(clave + ':repeticiones')
    else:
        # El original no acepta pipeline; la transacción necesita encolar ambos borrados.
        # Prepara ambos borrados dentro de la transacción del llamador.
        pipeline.delete(clave, clave + ':repeticiones')


def es_sesion_actual(session_id, referencia):
    # Comprueba que la referencia siga apuntando a este ID.
    return redis_client.get(referencia) == session_id


def cerrar_sesion(session_id, referencia):
    # Un cierre tardío no retira la referencia de una sesión más reciente.
    # Limita los reintentos si otras peticiones modifican la referencia.
    for _ in range(8):
        # Agrupa los comandos y libera la conexión al salir del bloque.
        with redis_client.pipeline() as pipe:
            try:
                # Vigila cambios antes de leer y decidir sobre la sesión vigente.
                pipe.watch(referencia)
                # Lee qué sesión ocupa ahora la referencia del cliente.
                actual = pipe.get(referencia)
                # Prepara los siguientes comandos para aplicarlos juntos con EXEC.
                pipe.multi()
                # Prepara el borrado del ID solicitado y sus marcas de mensajes.
                eliminar_sesion(session_id, pipeline=pipe)
                # Conserva la referencia si ya pertenece a una sesión más reciente.
                if actual == session_id:
                    # Prepara el borrado de la referencia que todavía pertenece a esta sesión.
                    pipe.delete(referencia)
                # Aplica juntos los cambios preparados; WATCH puede impedir la confirmación.
                pipe.execute()
                return
            # Otra petición cambió la clave vigilada; este intento no se confirmó.
            except WatchError:
                continue
    raise RuntimeError('La sesión cambió durante su cierre. Intenta de nuevo.')


# Resuelve y cierra la sesión vigente a partir de su referencia.
def invalidar_sesion(referencia):
    session_id = redis_client.get(referencia)
    if session_id:
        cerrar_sesion(session_id, referencia)


# Acepta una sola vez cada ID de mensaje dentro de la sesión.
def registrar_peticion(session_id, peticion_id):
    clave = _clave(session_id)
    # Agrupa los comandos y libera la conexión al salir del bloque.
    with redis_client.pipeline() as pipe:
        try:
            # Detecta si la sesión cambia antes de registrar el mensaje.
            pipe.watch(clave)
            # Lee cuánto tiempo pueden conservarse las marcas de esta sesión.
            ttl = pipe.ttl(clave)
            # Exige una sesión viva y del arranque actual antes de aceptar el mensaje.
            if ttl <= 0 or pipe.hget(clave, 'epoca') != id_arranque_redis(pipe):
                # Indica al controlador que la sesión no permite aceptar el mensaje.
                return -1
            # Prepara los siguientes comandos para aplicarlos juntos con EXEC.
            pipe.multi()
            # Prepara SADD: al ejecutar, 1 significa nuevo y 0 repetido.
            pipe.sadd(clave + ':repeticiones', peticion_id)
            # Prepara el vencimiento de las marcas junto con la sesión.
            pipe.expire(clave + ':repeticiones', ttl)
            # Confirma el registro del mensaje junto con el TTL de sus marcas.
            resultados = pipe.execute()
            # Devuelve el resultado de SADD para detectar una repetición.
            return int(resultados[0])
        # Otra petición cambió la clave vigilada; este intento no se confirmó.
        except WatchError:
            # Indica al controlador que la sesión no permite aceptar el mensaje.
            return -1


def recorrer_sesiones(prefijo):
    # Recorre solo las referencias del proyecto, sin cargar todas las claves.
    for referencia in redis_client.scan_iter(match=prefijo + 'cliente:*'):
        session_id = redis_client.get(referencia)
        if session_id:
            # Entrega una sesión por vez para que la limpieza la compruebe.
            yield referencia, session_id, obtener_sesion(session_id)


def revocar_caducadas(prefijo):
    # Cuenta las referencias inválidas que retire esta limpieza.
    retiradas = 0
    for referencia, session_id, registro in recorrer_sesiones(prefijo):
        # Selecciona registros inválidos o con la fecha de vencimiento cumplida.
        if registro is None or registro['expira'] <= time.time():
            cerrar_sesion(session_id, referencia)
            # Cuenta cada referencia retirada durante el recorrido.
            retiradas += 1
    return retiradas
