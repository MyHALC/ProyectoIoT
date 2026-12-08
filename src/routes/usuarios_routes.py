from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from db.mysql.connection import obtener_db

from controllers.usuarios_controller import (
    usuarios_controller
)

from schemas.usuario_schema import (
    RegistroRequest,
    LoginRequest,
    UsuarioConsultaCorreo,
    UsuarioListado,
    UsuarioResponse,
    LoginRespuesta
)

from fastapi import Response

from db.redis.session_repository import (
    SESSION_COOKIE,
    SESSION_TTL,
    COOKIE_PATH,
    COOKIE_SECURE
)

router = APIRouter()


# ============================
# LOGIN
# ============================

@router.post(
    "/login/",
    response_model=LoginRespuesta
)
def validar_usuario(
    datos: LoginRequest,
    response: Response,
    db: Session = Depends(obtener_db)
):

    resultado, session_id = (
        usuarios_controller.validar_usuario(datos, db)
    )

    response.set_cookie(
        key=SESSION_COOKIE,
        value=session_id,
        max_age=SESSION_TTL,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        path=COOKIE_PATH
    )

    return resultado


# ============================
# CONSULTAR POR CORREO
# ============================

@router.get(
    "/por-correo",
    response_model=UsuarioResponse
)
def consultar_usuario(
    datos: Annotated[
        UsuarioConsultaCorreo,
        Query()
    ],
    db: Session = Depends(obtener_db)
):
    return usuarios_controller.obtener_usuario_por_correo(
        datos, db
    )


# ============================
# LISTAR USUARIOS
# ============================

@router.get(
    "/",
    response_model=list[UsuarioResponse]
)
def listar_usuarios(
    datos: Annotated[
        UsuarioListado,
        Query()
    ],
    db: Session = Depends(obtener_db)
):
    return usuarios_controller.listar_usuarios(
        datos, db
    )

# Adaptadores: las rutas delegan en los controladores y métodos del ZIP.
from fastapi import Request, Response
from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from schemas.cifrado_schema import PeticionLoginCifrada, PeticionLoginFrontend, PeticionCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto
from db.mysql.connection import obtener_db

@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return AutenticacionController().reto(db, 'usuario', datos.id_cliente)

@router.post('/login/', response_model=RespuestaCifrada)
def integracion_login(datos: PeticionLoginFrontend, response: Response, db: Session = Depends(obtener_db)):
    return AutenticacionController().iniciar(db, 'usuario', datos, response)

@router.post('/cambiar-contrasena', response_model=RespuestaCifrada)
def integracion_contrasena_inicial(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    # Primer cambio (contraseña provisional). La sesión provisional solo permite esto, ver perfil o salir.
    return SesionesController().procesar_peticion(datos, db, 'contrasena_inicial', id_cookie=request.cookies.get('iot_sid'))

@router.post('/perfil/contrasena', response_model=RespuestaCifrada)
def integracion_contrasena(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'cambiar_contrasena', id_cookie=request.cookies.get('iot_sid'))

@router.post('/por-correo', response_model=RespuestaCifrada)
def integracion_por_correo(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'usuario_por_correo', id_cookie=request.cookies.get('iot_sid'))


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
