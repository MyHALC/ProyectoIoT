from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from controllers.autenticacion_controller import AutenticacionController
from db.redis.session_repository import SESSION_COOKIE
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionLoginCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto

router = APIRouter()
autenticacion = AutenticacionController()

# El registro de usuarios ya no es público: lo hace un administrador en POST /api/admin/registro/usuario
# (routes/registro_routes.py). La contraseña provisional llega por correo y se cambia en /cambiar-contrasena.


@router.post('/reto/')
def reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'usuario', datos.id_cliente)


@router.post('/login/', response_model=RespuestaCifrada)
def login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'usuario', datos)


# Operaciones nuevas: conservan nuestro canal cifrado y anti-reenvio.
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada
from controllers.sesiones_controller import SesionesController


@router.post('/cambiar-contrasena', response_model=RespuestaCifrada)
def contrasena_inicial(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    # Primer cambio (contraseña provisional). La sesión provisional solo permite esto, ver perfil o salir.
    return SesionesController().procesar_peticion(
        datos, db, 'contrasena_inicial', id_cookie=request.cookies.get(SESSION_COOKIE), tipo_requerido='usuario')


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
