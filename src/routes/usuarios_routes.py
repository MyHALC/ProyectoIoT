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
# REGISTRO
# ============================

@router.post(
    "/registro/",
    status_code=201,
    response_model=UsuarioResponse
)
def crear_usuario(
    datos: RegistroRequest,
    db: Session = Depends(obtener_db)
):
    return usuarios_controller.crear_usuario(
        datos, db
    )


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

# Integración del reto, HMAC y sesiones conservando las rutas del ZIP.
from fastapi import APIRouter, Depends

from sqlalchemy.orm import Session

from controllers.autenticacion_controller import AutenticacionController

from controllers.usuarios_controller import UsuariosController

from db.sql import obtener_db

from schemas.cifrado_schema import PeticionCifrada, PeticionLoginCifrada, RespuestaCifrada

from controllers.sesiones_controller import SesionesController

from schemas.identidad import RegistroPersona

from schemas.peticiones import SolicitudReto

autenticacion = AutenticacionController()

usuarios = UsuariosController()

@router.post('/registro/', response_model=RespuestaCifrada)
def integracion_registrar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Igual que administradores y dispositivos: lo registra un administrador con sesión (canal cifrado).
    return SesionesController().procesar_peticion(datos, db, 'registrar_usuario')

@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'usuario', datos.id_cliente)

@router.post('/login/', response_model=RespuestaCifrada)
def integracion_login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'usuario', datos)

from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada

from controllers.sesiones_controller import SesionesController

@router.post('/por-correo', response_model=RespuestaCifrada)
def integracion_consultar_usuario(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'usuario_por_correo')

@router.post('/cambiar-contrasena', response_model=RespuestaCifrada)
def integracion_contrasena_inicial(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Primer cambio (contraseña provisional enviada por correo). La sesión provisional solo permite esto.
    return SesionesController().procesar_peticion(datos, db, 'contrasena_inicial')


@router.post('/perfil/contrasena', response_model=RespuestaCifrada)
def integracion_cambiar_contrasena(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'cambiar_contrasena')


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
