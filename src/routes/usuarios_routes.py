from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from controllers.autenticacion_controller import AutenticacionController
from controllers.usuarios_controller import UsuariosController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionLoginCifrada, RespuestaCifrada
from schemas.identidad import RegistroPersona
from schemas.peticiones import SolicitudReto

router = APIRouter()
autenticacion = AutenticacionController()
usuarios = UsuariosController()


@router.post('/registro/', status_code=201)
def registrar(datos: RegistroPersona, db: Session = Depends(obtener_db)):
    return usuarios.registrar(datos, db)


@router.post('/reto/')
def reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'usuario', datos.id_cliente)


@router.post('/login/', response_model=RespuestaCifrada)
def login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'usuario', datos)


# Operaciones nuevas: conservan nuestro canal cifrado y anti-reenvio.
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada
from controllers.sesiones_controller import SesionesController


@router.post('/por-correo', response_model=RespuestaCifrada)
def consultar_usuario(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'usuario_por_correo')


# Endpoints de perfil y monitoreo; reutilizan el canal cifrado actual.
sesiones_controller = SesionesController()


@router.post('/perfil/', response_model=RespuestaCifrada)
def consultar_perfil(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'perfil_usuario', tipo_requerido='usuario'
    )


@router.patch('/perfil/', response_model=RespuestaCifrada)
def actualizar_perfil(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'actualizar_perfil_usuario', tipo_requerido='usuario'
    )


@router.post('/perfil/contrasena/', response_model=RespuestaCifrada)
def cambiar_contrasena(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'contrasena_usuario', tipo_requerido='usuario'
    )


@router.post('/perfil/sesion/', response_model=RespuestaCifrada)
def consultar_sesion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'sesion_usuario', tipo_requerido='usuario'
    )


@router.post('/perfil/sesion/cerrar/', response_model=RespuestaCifrada)
def cerrar_sesion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'cerrar_sesion_usuario', tipo_requerido='usuario'
    )


@router.post('/dispositivos/monitoreo/', response_model=RespuestaCifrada)
def monitorear_dispositivos(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'monitorear_dispositivos_usuario', tipo_requerido='usuario'
    )
from schemas.perfil_usuario_schema import PeticionFotoCifrada
from db.redis.session_repository import SESSION_COOKIE
from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from sqlalchemy.orm import Session
from controllers.autenticacion_controller import AutenticacionController
from controllers.usuarios_controller import UsuariosController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionLoginCifrada, RespuestaCifrada
from schemas.identidad import RegistroPersona
from schemas.peticiones import SolicitudReto

router = APIRouter()
autenticacion = AutenticacionController()
usuarios = UsuariosController()


@router.post('/registro/', status_code=403)
def registro_publico_desactivado():
    from fastapi import HTTPException
    raise HTTPException(403, detail='El registro de usuarios requiere una sesión de administrador.')


@router.post('/reto/')
def reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'usuario', datos.id_cliente)


@router.post('/login/', response_model=RespuestaCifrada)
def login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'usuario', datos)


# Operaciones nuevas: conservan nuestro canal cifrado y anti-reenvio.
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada
from controllers.sesiones_controller import SesionesController


@router.post('/por-correo', response_model=RespuestaCifrada)
def consultar_usuario(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'usuario_por_correo')


# Endpoints de perfil y monitoreo; reutilizan el canal cifrado actual.
sesiones_controller = SesionesController()


@router.post('/perfil/', response_model=RespuestaCifrada)
def consultar_perfil(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'perfil_usuario', id_cookie=request.cookies.get(SESSION_COOKIE)
    )


@router.patch('/perfil/', response_model=RespuestaCifrada)
def actualizar_perfil(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'actualizar_perfil_usuario', id_cookie=request.cookies.get(SESSION_COOKIE)
    )


@router.post('/perfil/contrasena/', response_model=RespuestaCifrada)
def cambiar_contrasena(datos: PeticionCifrada, background_tasks: BackgroundTasks,
                       db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'contrasena_usuario', tareas_respuesta=background_tasks
    )


@router.put('/perfil/foto/', response_model=RespuestaCifrada)
def cambiar_foto(datos: PeticionFotoCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController(archivo=datos.contenido).procesar_peticion(
        datos, db, 'cambiar_foto_usuario', id_cookie=request.cookies.get(SESSION_COOKIE)
    )


@router.delete('/perfil/foto/', response_model=RespuestaCifrada)
def borrar_foto(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'borrar_foto_usuario', id_cookie=request.cookies.get(SESSION_COOKIE)
    )


@router.post('/perfil/sesion/', response_model=RespuestaCifrada)
def consultar_sesion(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'sesion_usuario', id_cookie=request.cookies.get(SESSION_COOKIE)
    )


@router.post('/perfil/sesion/cerrar/', response_model=RespuestaCifrada)
def cerrar_sesion(datos: PeticionCifrada, request: Request, response: Response, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'cerrar_sesion_usuario', id_cookie=request.cookies.get(SESSION_COOKIE), response=response
    )


@router.post('/dispositivos/monitoreo/', response_model=RespuestaCifrada)
def monitorear_dispositivos(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'monitorear_dispositivos_usuario', id_cookie=request.cookies.get(SESSION_COOKIE)
    )


# Gestión de usuarios por un administrador (rutas propias para las acciones cifradas que ya
# existían por /api/comunicacion/). Mismo paquete cifrado; el backend exige que la acción
# cifrada sea la de cada ruta y, en /{id_pub}/activo, que datos.id_pub coincida con la ruta.
# Los permisos los siguen aplicando las acciones (solo administradores).
@router.post('/listar_usuarios', response_model=RespuestaCifrada)
def listar_usuarios(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'usuarios')


@router.post('/alta/', response_model=RespuestaCifrada)
def alta_usuario(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Alta hecha por un administrador autenticado (a diferencia de /registro/, que no usa sesión).
    return SesionesController().procesar_peticion(datos, db, 'registrar_usuario')


@router.patch('/{id_pub}/activo', response_model=RespuestaCifrada)
def estado_usuario(id_pub: int, datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'estado_usuario', id_requerido=id_pub)


# Dispositivos asignados al usuario de la sesión (aunque todavía no tengan lecturas).
@router.post('/dispositivos/', response_model=RespuestaCifrada)
def dispositivos_asignados(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'dispositivos_usuario', id_cookie=request.cookies.get(SESSION_COOKIE),
        tipo_requerido='usuario')
