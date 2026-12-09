from db.redis.session_repository import SESSION_COOKIE, COOKIE_PATH
import hashlib
import secrets
import time
from cryptography.exceptions import InvalidTag
from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from config import config
from db.mysql.repositorio import RepositorioIdentidades
# Utiliza nuestra gestión de creación, consulta y cierre de sesiones.
from seguridad.sesiones import RepositorioSesiones
# Usa el cifrado original con la llave recuperada de nuestra sesión.
from seguridad.cifrado import cifrar_con_sesion, descifrar_con_sesion
from seguridad.auditoria import Auditoria
from seguridad.confianza import Confianza
from seguridad.protocolo import Protocolo
# Valida el contenido de la petición después de descifrarlo.
from schemas.sesion_schema import PeticionSesion
from schemas.identidad import RegistroDispositivo, RegistroPersona
from schemas.administrador_schema import (AdministradorListado, AdministradorActivoSolicitud,
    AdministradorPerfilActualizar, AdministradorContrasenaInicial, AdministradorContrasenaPerfil)
from schemas.instalacion_schema import InstalacionActualizar
from schemas.usuario_schema import UsuarioConsultaCorreo
from .instalacion_controller import InstalacionController
from .administradores_controller import AdministradoresController
from .dispositivos_controller import DispositivosController
from .registros_iot_controller import RegistrosIoTController
from .usuarios_controller import UsuariosController
from .contrasenas_controller import ContrasenasController
from servicios.fotos import Fotos

# Mientras contra_cambiada = 0 (contraseña provisional) la sesión solo puede cambiarla, ver su perfil o salir.
# La restricción se decide en CADA petición con el valor guardado en MariaDB (no con lo que haya en Redis).
ACCIONES_CAMBIO_PENDIENTE = frozenset({'contrasena_inicial', 'salir', 'perfil', 'sesion_actual'})
# Tras cambiar la contraseña la sesión se cierra y hay que iniciar sesión otra vez con la nueva.
ACCIONES_QUE_CIERRAN = frozenset({'salir', 'cerrar_sesion_usuario', 'contrasena_inicial',
                                  'cambiar_contrasena', 'contrasena_usuario'})
# Los registros solo se aceptan en su endpoint dedicado: POST /api/admin/registro/{entidad}
# (o en el endpoint propio de cada entidad), nunca por la entrada general /api/comunicacion/.
ACCIONES_SOLO_ENDPOINT = frozenset({'registrar_usuario', 'registrar_administrador',
                                    'registrar_dispositivo', 'registrar_aplicacion'})
# Nombres de acción del ZIP del usuario y la acción interna a la que equivalen.
ACCIONES_USUARIO = {'perfil_usuario': 'perfil', 'contrasena_usuario': 'cambiar_contrasena',
                    'cambiar_foto_usuario': 'subir_foto', 'borrar_foto_usuario': 'eliminar_foto',
                    'sesion_usuario': 'sesion_actual', 'cerrar_sesion_usuario': 'salir',
                    'monitorear_dispositivos_usuario': 'consumo_info_disp'}


class SesionesController:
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
            from db.redis.session_repository import COOKIE_SECURE
            response.set_cookie(SESSION_COOKIE, sesion['id_sesion'],
                                max_age=config.duracion_sesion(entidad.tipo),
                                httponly=True, secure=COOKIE_SECURE, samesite='lax', path=COOKIE_PATH)
        return respuesta

    def __init__(self, archivo=None):
        # Contenido binario recibido fuera del paquete cifrado (subida de foto).
        # Su SHA-256 viaja dentro de la petición cifrada y se comprueba antes de usarlo.
        self.archivo = archivo

    def procesar_peticion(self, paquete, db, accion_requerida=None, id_requerido=None, id_cookie=None, response=None, tipo_requerido=None):
        # La cookie del ZIP, si se envía, debe coincidir con el paquete cifrado.
        if id_cookie and id_cookie != paquete.id_sesion:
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
        # El primer segmento del endpoint (p. ej. /api/admin/...) dice QUIÉN actúa; la sesión lo confirma.
        if tipo_requerido is not None and entidad.tipo != tipo_requerido:
            raise HTTPException(403, detail='Este endpoint no corresponde al tipo de la sesión.')
        if peticion.accion in ACCIONES_SOLO_ENDPOINT and accion_requerida is None:
            raise HTTPException(403, detail='Esta operación solo se permite en su endpoint dedicado.')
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
        if ok and peticion.accion in ACCIONES_QUE_CIERRAN:
            # Borra la sesión después de cifrar la confirmación de salida o del cambio de contraseña.
            repo.cerrar(paquete.id_sesion, sesion)
            if response is not None:
                response.delete_cookie(SESSION_COOKIE, path=COOKIE_PATH)
            Auditoria.registrar('sesion_cerrada', tipo=entidad.tipo, id_cliente=entidad.id_pub)
        # Registra la acción atendida y si tuvo éxito.
        Auditoria.registrar('operacion', tipo=entidad.tipo, id_cliente=entidad.id_pub,
                           accion=peticion.accion, ok=ok)
        return respuesta

    # Descifra y valida el contenido; todavía no ejecuta la operación.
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
        # Delega las acciones existentes y conserva sus permisos.
        # Lee la acción y los datos que ya superaron la validación.
        accion, datos = peticion.accion, peticion.datos
        # Sesión limitada: con contraseña provisional solo se permite cambiarla, ver el perfil o salir.
        # Se decide con el valor guardado en MariaDB y con la acción ya traducida a su equivalente interno.
        if (entidad.tipo in ('usuario', 'administrador') and entidad.seguridad.contra_cambiada == 0
                and (ACCIONES_USUARIO.get(accion, accion) if entidad.tipo == 'usuario' else accion)
                not in ACCIONES_CAMBIO_PENDIENTE):
            return False, 'Debes cambiar tu contraseña provisional antes de continuar.'
        # Entrada exclusiva del perfil de usuario, preparada para conectar su función de contraseña.
        if accion == 'contrasena_usuario' and entidad.tipo == 'usuario':
            return True, UsuariosController().cambiar_contrasena_perfil(datos, db, entidad)
        # Los nombres del ZIP delegan en las acciones que ya tiene el backend.
        if accion in ACCIONES_USUARIO:
            if entidad.tipo != 'usuario':
                return False, 'Operación no autorizada.'
            accion = ACCIONES_USUARIO[accion]
        # Delega las lecturas y sus permisos al controlador de telemetría.
        if accion == 'registrar_lectura':
            return True, RegistrosIoTController.registrar(datos, entidad)
        if accion == 'ultima_lectura':
            return True, RegistrosIoTController.ultima(datos, entidad, db)
        if accion in ('historial_lecturas', 'resumen_lecturas', 'alertas_lecturas', 'consumo_lecturas'):
            from .mediciones_controller import MedicionesController
            metodos = {'historial_lecturas': MedicionesController.historial,
                       'resumen_lecturas': MedicionesController.resumen,
                       'alertas_lecturas': MedicionesController.alertas,
                       'consumo_lecturas': MedicionesController.consumo}
            return True, metodos[accion](datos, entidad, db)
        if accion == 'consumo_info_disp' and entidad.tipo in ('usuario', 'administrador'):
            from .consumo_disp_controller import ConsumoDispController
            return True, ConsumoDispController().consumir_desde_entidad(datos, entidad, db)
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
        if accion == 'perfil' and entidad.tipo != 'dispositivo':
            return True, {**entidad.publica(), 'foto': Fotos.version(entidad)}
        if accion == 'actualizar_perfil_usuario':
            if entidad.tipo != 'usuario':
                return False, 'Operación no autorizada.'
            return True, UsuariosController().actualizar_perfil(datos, db, entidad)
        # Acciones propias de cualquier persona (usuario o administrador).
        if entidad.tipo in ('usuario', 'administrador'):
            personas = AdministradoresController() if entidad.tipo == 'administrador' else UsuariosController()
            if accion in ('contrasena_inicial', 'cambiar_contrasena'):
                modelo = AdministradorContrasenaInicial if accion == 'contrasena_inicial' else AdministradorContrasenaPerfil
                cambio = modelo.model_validate(datos)
                # Cambio con re-sello de la llave de identidad (la contraseña y contra_cambiada están sellados).
                return True, ContrasenasController.cambiar(
                    cambio.contrasena_nueva, db, entidad, provisional=accion == 'contrasena_inicial',
                    contrasena_actual=getattr(cambio, 'contrasena_actual', None))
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
        administradores = AdministradoresController()
        if accion == 'consultar_instalacion':
            return True, InstalacionController.consultar_instalacion(db, entidad)
        if accion == 'actualizar_instalacion':
            return True, InstalacionController.actualizar_instalacion(InstalacionActualizar.model_validate(datos), db, entidad)
        if accion == 'administradores':
            return True, administradores.listar_administradores(AdministradorListado.model_validate(datos), db, entidad)
        if accion == 'perfil_administrador':
            return True, administradores.consultar_perfil(entidad)
        if accion == 'actualizar_perfil':
            return True, administradores.actualizar_perfil(AdministradorPerfilActualizar.model_validate(datos), db, entidad)
        if accion == 'estado_administrador':
            cambio = AdministradorActivoSolicitud.model_validate(datos)
            return True, administradores.cambiar_estado_administrador(cambio.id_pub, cambio, db, entidad)
        if accion in ('usuario_por_correo', 'administrador_por_correo'):
            consulta = UsuarioConsultaCorreo.model_validate(datos)
            tipo = 'usuario' if accion == 'usuario_por_correo' else 'administrador'
            encontrada = RepositorioIdentidades(db).buscar_persona(tipo, consulta.correo)
            if encontrada is None:
                raise HTTPException(404, detail='Cuenta no encontrada.')
            return True, encontrada.publica()
        if accion == 'consultar_dispositivos':
            return True, DispositivosController.consultar(datos, db, entidad)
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
        if accion in ('registrar_aplicacion', 'aplicaciones', 'aplicacion_por_id',
                      'actualizar_aplicacion', 'estado_aplicacion'):
            # Solo el máster (lo comprueba cada método de AplicacionesController).
            from .aplicaciones_controller import AplicacionesController
            from schemas.aplicacion_schema import (AplicacionRegistroRequest, AplicacionActualizarRequest,
                                                   AplicacionActivoActualizar)
            aplicaciones = AplicacionesController()
            if accion == 'registrar_aplicacion':
                return True, aplicaciones.registrar(AplicacionRegistroRequest.model_validate(datos), db, entidad)
            if accion == 'aplicaciones':
                return True, aplicaciones.listar_aplicaciones(db, entidad)
            sin_id = {k: v for k, v in datos.items() if k != 'id_pub'}
            if accion == 'aplicacion_por_id':
                return True, aplicaciones.consultar_aplicacion(datos['id_pub'], db, entidad)
            if accion == 'actualizar_aplicacion':
                cambio = AplicacionActualizarRequest.model_validate(sin_id)
                return True, aplicaciones.actualizar_aplicacion(datos['id_pub'], cambio, db, entidad)
            cambio = AplicacionActivoActualizar.model_validate(sin_id)
            return True, aplicaciones.cambiar_estado_aplicacion(datos['id_pub'], cambio, db, entidad)
        if accion == 'estado_usuario':
            cambio = AdministradorActivoSolicitud.model_validate(datos)
            return True, UsuariosController().cambiar_estado(cambio.id_pub, cambio.activo, db, entidad)
        if accion == 'asignar_dispositivo':
            return True, DispositivosController().asignar(datos, db, entidad)
        if accion == 'quitar_dispositivo':
            return True, DispositivosController().quitar(datos, db, entidad)
        if accion == 'actualizar_dispositivo':
            return True, DispositivosController().actualizar(datos['id_pub'], datos, db, entidad)
        if accion == 'estado_dispositivo':
            cambio = AdministradorActivoSolicitud.model_validate(datos)
            return True, DispositivosController().cambiar_estado(cambio.id_pub, cambio.activo, db, entidad)
        if accion == 'registrar_administrador':
            # Valida los datos del administrador antes de delegar su registro.
            registro = RegistroPersona.model_validate(datos)
            return True, AdministradoresController().registrar(registro, db, entidad)
        return False, 'Operación no autorizada.'
