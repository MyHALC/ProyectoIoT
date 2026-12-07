import hashlib
from servicios.fotos import Fotos
from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from seguridad.almacen_llaves import AlmacenLlaves
import secrets
import time
from cryptography.exceptions import InvalidTag
from seguridad.cifrado import config
from db.mysql.repositorio import RepositorioIdentidades
from seguridad.sesiones import RepositorioSesiones
from seguridad.cifrado import cifrar_con_sesion, descifrar_con_sesion
from seguridad.auditoria import Auditoria
from seguridad.confianza import Confianza
from seguridad.protocolo import Protocolo
from schemas.sesion_schema import PeticionSesion
from schemas.identidad import RegistroDispositivo, RegistroPersona
from schemas.administrador_schema import (AdministradorListado, AdministradorActivoSolicitud,
    AdministradorPerfilActualizar, AdministradorContrasenaInicial, AdministradorContrasenaPerfil)
from schemas.instalacion_schema import InstalacionActualizar
from schemas.usuario_schema import UsuarioConsultaCorreo
from redis.exceptions import RedisError


class SesionesController:
    # Consulta interna para controladores; no es una ruta HTTP en claro.
    def consultar_sesion(self, session_id: str | None) -> dict:
        if not session_id:
            raise HTTPException(status_code=401, detail='No existe una sesión activa.')
        try:
            datos = RepositorioSesiones().obtener(session_id)
        except RedisError as error:
            raise HTTPException(status_code=503, detail='Redis no está disponible.') from error
        if datos is None:
            raise HTTPException(status_code=401, detail='Sesión inválida o expirada.')
        return datos

    @staticmethod
    def iniciar(entidad, llave_identidad, *, aad=None, response=None):
        # Recibe la identidad aprobada y entrega su sesión cifrada.
        repo = RepositorioSesiones()
        # Genera y guarda la sesión de la identidad ya autenticada.
        sesion = repo.crear(entidad)
        try:
            # Cifra la entrega con la llave de identidad; la de sesión queda dentro.
            respuesta = Protocolo.paquete(sesion, llave_identidad, aad=aad)
        # Si no se pudo preparar la entrega, retira la sesión recién creada.
        except Exception:
            repo.cerrar(sesion['id_sesion'], {'tipo_cuenta': entidad.tipo, 'id_pub': entidad.id_pub})
            raise
        # Registra el evento sin incluir ninguna llave.
        Auditoria.registrar('sesion_creada', metodo=config.modo,
                           tipo=entidad.tipo, id_cliente=entidad.id_pub)
        if response is not None:
            from db.redis.session_repository import SESSION_COOKIE, COOKIE_PATH, COOKIE_SECURE, duracion_sesion
            response.set_cookie(SESSION_COOKIE, sesion['id_sesion'],
                                max_age=duracion_sesion(entidad.tipo, config.ttl),
                                httponly=True, secure=COOKIE_SECURE, samesite='lax', path=COOKIE_PATH)
        return respuesta

    def procesar_peticion(self, paquete, db, accion_requerida=None, id_requerido=None, id_cookie=None):
        # El ID viaja en el paquete; la cookie, si existe, solo comprueba que coincida.
        if not paquete.id_sesion:
            raise HTTPException(401, detail='Falta el identificador de sesión en el paquete.')
        if id_cookie and paquete.id_sesion != id_cookie:
            raise HTTPException(401, detail='Los identificadores de sesión no coinciden.')
        # Consulta, descifra, valida, ejecuta y responde.
        repo = RepositorioSesiones()
        # Busca la sesión usando el ID exterior del paquete.
        sesion = repo.obtener(paquete.id_sesion)
        # Impide procesar el contenido si no hay una sesión válida.
        if sesion is None:
            raise HTTPException(401, detail='Sesión inválida o vencida.')
        # Reconstruye la petición y obtiene la identidad asociada antes de operar.
        entidad, peticion, epoca = self._reconstruir_peticion(paquete, sesion, db, accion_requerida)
        if id_requerido is not None and peticion.datos.get('id_pub') != id_requerido:
            raise HTTPException(401, detail='El identificador no corresponde al endpoint.')

        # Avanza el contador antes de ejecutar la acción.
        estado = repo.registrar_peticion(paquete.id_sesion, peticion.contador_peticion, epoca)
        # Un contador repetido o atrasado no vuelve a ejecutar la operación.
        if estado == 0:
            raise HTTPException(409, detail='Contador de petición ya utilizado.')
        # La sesión dejó de estar disponible durante la comprobación.
        if estado < 0:
            raise HTTPException(401, detail='Sesión vencida.')

        try:
            # Delega la operación y conserva su resultado para la respuesta.
            ok, resultado = self._ejecutar_accion(peticion, entidad, db, sesion)
        # Convierte los datos inválidos de la operación en un resultado de fallo.
        except ValueError:
            ok, resultado = False, 'Los datos de la operación no son válidos.'
        # Prepara la respuesta cifrada mientras la llave sigue en Redis.
        respuesta = self._cifrar_respuesta(peticion, ok, resultado)
        if peticion.accion == 'salir':
            # Borra la sesión después de cifrar la confirmación de salida.
            repo.cerrar(paquete.id_sesion, sesion)
            Auditoria.registrar('sesion_cerrada', tipo=entidad.tipo, id_cliente=entidad.id_pub)
        # Registra la acción atendida y si tuvo éxito.
        Auditoria.registrar('operacion', tipo=entidad.tipo, id_cliente=entidad.id_pub,
                           accion=peticion.accion, ok=ok)
        return respuesta

    @staticmethod
    def _reconstruir_peticion(paquete, sesion, db, accion_requerida):
        try:
            # Recupera la llave de Redis y llama al descifrado original.
            contenido = descifrar_con_sesion(paquete.id_sesion, paquete.pl_c, paquete.iv)
            # Convierte el contenido a JSON y exige nuestro esquema de sesión.
            peticion = PeticionSesion.model_validate(Protocolo.leer_json(contenido))
            # Los datos declarados deben corresponder a la sesión de Redis.
            if (peticion.id_sesion, peticion.id_cliente, peticion.tipo, peticion.servidor) != (
                    paquete.id_sesion, sesion['id_pub'], sesion['tipo_cuenta'], config.servidor):
                raise ValueError('La petición no corresponde a la sesión.')
            # Acepta mensajes emitidos hasta 60 segundos antes o después.
            if abs(time.time() - peticion.emitida) > 60:
                raise ValueError('Petición fuera de tiempo.')
            # Las rutas de consulta y cierre exigen su acción específica.
            if accion_requerida and peticion.accion != accion_requerida:
                raise ValueError('La acción no corresponde al endpoint.')
            # Reutiliza la consulta SQL para obtener la identidad vinculada a Redis.
            entidad = RepositorioIdentidades(db).por_id(sesion['tipo_cuenta'], sesion['id_pub'])
            if entidad is None:
                raise ValueError('Identidad no encontrada.')
            # Comprueba la confianza aun si una invalidación en Redis falló antes.
            Confianza.llave(entidad)
            epoca = RepositorioSesiones().comprobar_identidad(paquete.id_sesion, entidad)
        # Un formato incorrecto o un fallo de autenticidad rechaza el paquete.
        except (ValueError, TypeError, KeyError, InvalidTag):
            raise HTTPException(401, detail='Petición cifrada inválida.') from None
        return entidad, peticion, epoca

    @staticmethod
    def _cifrar_respuesta(peticion, ok, resultado):
        # Conserva el contexto validado; acción y datos pertenecen a la petición.
        # Conserva los identificadores; omite los datos propios de la entrada.
        respuesta = peticion.model_dump(exclude={'accion', 'datos', 'emitida'})
        # Añade el resultado y lo distingue de una petición.
        respuesta.update(direccion='respuesta', ok=ok, resultado=jsonable_encoder(resultado))
        # Genera un IV nuevo para este cifrado.
        iv = secrets.token_bytes(12)
        # Cifra el JSON con la llave de sesión mediante el módulo original.
        cifrado = cifrar_con_sesion(peticion.id_sesion, Protocolo.json(respuesta), iv)
        if cifrado is None:
            raise HTTPException(401, detail='Sesión inválida o vencida.')
        # Representa el cifrado y el IV como texto para enviarlos en JSON.
        return {'pl_c': Protocolo.base64(cifrado), 'iv': Protocolo.base64(iv)}

    def _ejecutar_accion(self, peticion, entidad, db, sesion):
        from .instalacion_controller import InstalacionController
        from .administradores_controller import AdministradoresController
        from .dispositivos_controller import DispositivosController
        from .registros_iot_controller import RegistrosIoTController
        from .usuarios_controller import UsuariosController
        # Delega las acciones existentes y conserva sus permisos.
        # Lee la acción y los datos que ya superaron la validación.
        accion, datos = peticion.accion, peticion.datos
        # Delega las lecturas y sus permisos al controlador de telemetría.
        if accion == 'registrar_lectura':
            return True, RegistrosIoTController.registrar(datos, entidad)
        if accion == 'ultima_lectura':
            return True, RegistrosIoTController.ultima(datos, entidad, db)
        # Devuelve los datos recibidos para demostrar la comunicación cifrada.
        if accion == 'eco':
            return True, datos
        # Prepara la confirmación; el cierre real ocurre después de cifrarla.
        if accion == 'salir':
            return True, {'mensaje': 'Sesión cerrada.'}
        # Devuelve tipo, ID público y vencimiento; no devuelve la llave.
        if accion == 'sesion_actual':
            return True, {'tipo': entidad.tipo, 'id_pub': entidad.id_pub, 'expira': int(sesion['expira'])}
        # Delega la representación pública del perfil de la persona.
        if accion == 'perfil' and entidad.tipo in ('usuario', 'administrador'):
            return True, {**entidad.publica(), 'foto': Fotos.version(entidad)}
        # Acciones propias de cualquier persona (usuario o administrador).
        if entidad.tipo in ('usuario', 'administrador'):
            personas = AdministradoresController() if entidad.tipo == 'administrador' else UsuariosController()
            if accion in ('contrasena_inicial', 'cambiar_contrasena'):
                modelo = AdministradorContrasenaInicial if accion == 'contrasena_inicial' else AdministradorContrasenaPerfil
                cambio = modelo.model_validate(datos)
                return True, personas.cambiar_contrasena(cambio.contrasena_nueva, db, entidad,
                    provisional=accion == 'contrasena_inicial', contrasena_actual=getattr(cambio, 'contrasena_actual', None))
            if accion == 'obtener_foto':
                return True, Fotos.leer(entidad)
            if accion == 'eliminar_foto':
                Fotos.eliminar(entidad)
                return True, {'foto': None}
            if accion == 'subir_foto':
                if self.archivo is None or datos.get('sha256') != hashlib.sha256(self.archivo).hexdigest():
                    return False, 'La imagen no corresponde a la petición firmada.'
                try:
                    return True, {'foto': Fotos.guardar(entidad, self.archivo)}
                except ValueError as error:
                    return False, str(error)
        # Las acciones restantes requieren una identidad de administrador.
        if entidad.tipo != 'administrador':
            return False, 'Operación no autorizada.'
        from .aplicaciones_controller import AplicacionesController
        from schemas.aplicacion_schema import (AplicacionRegistroRequest, AplicacionActualizarRequest,
                                               AplicacionActivoActualizar)
        aplicaciones = AplicacionesController()
        if accion == 'registrar_aplicacion':
            return True, aplicaciones.registrar_aplicacion(AplicacionRegistroRequest.model_validate(datos), db, entidad)
        if accion == 'aplicaciones':
            return True, aplicaciones.listar_aplicaciones(db, entidad)
        if accion == 'aplicacion_por_id':
            return True, aplicaciones.consultar_aplicacion(datos['id_pub'], db, entidad)
        if accion == 'actualizar_aplicacion':
            cambio = AplicacionActualizarRequest.model_validate({k: v for k, v in datos.items() if k != 'id_pub'})
            return True, aplicaciones.actualizar_aplicacion(datos['id_pub'], cambio, db, entidad)
        if accion == 'estado_aplicacion':
            cambio = AplicacionActivoActualizar.model_validate({k: v for k, v in datos.items() if k != 'id_pub'})
            return True, aplicaciones.cambiar_estado_aplicacion(datos['id_pub'], cambio, db, entidad)
        administradores = AdministradoresController()
        if accion == 'consultar_instalacion':
            return True, InstalacionController().consultar_instalacion(peticion.id_sesion, db)
        if accion == 'actualizar_instalacion':
            return True, InstalacionController().actualizar_instalacion(InstalacionActualizar.model_validate(datos), peticion.id_sesion, db)
        if accion == 'administradores':
            return True, administradores.listar_administradores(AdministradorListado.model_validate(datos), db, entidad)
        if accion == 'perfil_administrador':
            return True, administradores.consultar_perfil(entidad, db)
        if accion == 'actualizar_perfil':
            return True, administradores.actualizar_perfil(AdministradorPerfilActualizar.model_validate(datos), db, entidad)
        if accion == 'estado_administrador':
            cambio = AdministradorActivoSolicitud.model_validate(datos)
            return True, administradores.cambiar_estado_administrador(cambio.id_pub, cambio, db, entidad)
        if accion in ('contrasena_inicial', 'cambiar_contrasena'):
            modelo = AdministradorContrasenaInicial if accion == 'contrasena_inicial' else AdministradorContrasenaPerfil
            cambio = modelo.model_validate(datos)
            return True, administradores.cambiar_contrasena(cambio.contrasena_nueva, db, entidad,
                provisional=accion == 'contrasena_inicial', contrasena_actual=getattr(cambio, 'contrasena_actual', None))
        if accion in ('usuario_por_correo', 'administrador_por_correo'):
            consulta = UsuarioConsultaCorreo.model_validate(datos)
            tipo = 'usuario' if accion == 'usuario_por_correo' else 'administrador'
            encontrada = RepositorioIdentidades(db).buscar_persona(tipo, consulta.correo)
            if encontrada is None:
                raise HTTPException(404, detail='Cuenta no encontrada.')
            return True, encontrada.publica()
        if accion == 'dispositivo_por_id':
            return True, DispositivosController().consultar_por_id(datos, db, entidad)
        if accion == 'dispositivos_por_admin':
            return True, DispositivosController().consultar_por_administrador(datos, db, entidad)
        # Reutiliza los listados existentes, sin implementar otras consultas aquí.
        if accion == 'usuarios':
            return True, UsuariosController.listar(db)
        if accion == 'dispositivos':
            return True, DispositivosController().listar(db)
        if accion == 'registrar_dispositivo':
            # Valida los datos del alta antes de llamar al controlador existente.
            registro = RegistroDispositivo.model_validate(datos)
            return True, DispositivosController().registrar(registro, db, entidad)
        if accion == 'registrar_usuario':
            # Alta hecha por un administrador: la cuenta queda vinculada, activa y se envía el correo.
            return True, UsuariosController().registrar(RegistroPersona.model_validate(datos), db, entidad)
        if accion == 'estado_usuario':
            cambio = AdministradorActivoSolicitud.model_validate(datos)
            return True, UsuariosController().cambiar_estado(cambio.id_pub, cambio.activo, db, entidad)
        if accion == 'estado_dispositivo':
            cambio = AdministradorActivoSolicitud.model_validate(datos)
            return True, DispositivosController().cambiar_estado(cambio.id_pub, cambio.activo, db, entidad)
        if accion == 'registrar_administrador':
            # Valida los datos del administrador antes de delegar su registro.
            registro = RegistroPersona.model_validate(datos)
            return True, AdministradoresController().registrar(registro, db, entidad)
        return False, 'Operación no autorizada.'

    def __init__(self, archivo=None):
        # Contenido binario recibido fuera del paquete cifrado (subida de foto).
        # Su SHA-256 viaja dentro de la petición cifrada y se comprueba antes de usarlo.
        self.archivo = archivo



sesiones_controller = SesionesController()
