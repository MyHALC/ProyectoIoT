from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from db.mysql.connection import obtener_db

from controllers.administradores_controller import (
    administradores_controller
)

from schemas.administrador_schema import (
    AdministradorRegistroRequest,
    AdministradorLoginRequest,
    AdministradorConsultaCorreo,
    AdministradorListado,
    AdministradorResponse,
    AdministradorLoginResponse,
    AdministradorActivoActualizar,
    AdministradorActivoResponse,
    AdministradorPerfilResponse,
    AdministradorPerfilActualizar,
    AdministradorContrasenaInicial,
    AdministradorContrasenaPerfil,
    AdministradorContrasenaResponse
)

from fastapi import Response, Request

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
    "/registro",
    status_code=201,
    response_model=AdministradorResponse
)
def crear_administrador(
    datos: AdministradorRegistroRequest,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return administradores_controller.crear_administrador(
        datos,
        db,
        session_id
    )


# ============================
# LOGIN DE ADMINISTRADOR
# ============================

@router.post(
    "/login/",
    response_model=AdministradorLoginResponse
)
def validar_administrador(
    datos: AdministradorLoginRequest,
    response: Response,
    db: Session = Depends(obtener_db)
):

    resultado, session_id = (
        administradores_controller.validar_administrador(
            datos, db
        )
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
    response_model=AdministradorResponse
)
def consultar_administrador(
    datos: Annotated[
        AdministradorConsultaCorreo,
        Query()
    ],
    db: Session = Depends(obtener_db)
):
    return administradores_controller.obtener_administrador_por_correo(
        datos, db
    )

# ============================
# LISTAR ADMINISTRADORES
# ============================

@router.get(
    "/listar_administradores",
    response_model=list[AdministradorResponse]
)
def listar_administradores(
    request: Request,
    datos: Annotated[
        AdministradorListado,
        Query()
    ],
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return administradores_controller.listar_administradores(
        datos,
        db,
        session_id
    )

# ============================
# CAMBIAR ESTADO ADMINISTRADOR
# ============================

@router.patch(
    "/master/administradores/{id_pub}/activo",
    response_model=AdministradorActivoResponse
)
def cambiar_estado_administrador(
    id_pub: int,
    datos: AdministradorActivoActualizar,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return administradores_controller.cambiar_estado_administrador(
        id_pub,
        datos,
        db,
        session_id
    )

# ============================
# CONSULTAR PERFIL
# ============================

@router.get(
    "/perfil",
    response_model=AdministradorPerfilResponse
)
def consultar_perfil(
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return administradores_controller.consultar_perfil(
        session_id,
        db
    )
# ============================
# ACTUALIZAR PERFIL
# ============================

@router.patch(
    "/perfil",
    response_model=AdministradorPerfilResponse
)
def actualizar_perfil(
    datos: AdministradorPerfilActualizar,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return administradores_controller.actualizar_perfil(
        datos,
        db,
        session_id
    )

# ============================
# CAMBIAR CONTRASEÑA PROVISIONAL
# ============================

@router.post(
    "/cambiar-contrasena",
    response_model=AdministradorContrasenaResponse
)
def cambiar_contrasena(
    datos: AdministradorContrasenaInicial,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return administradores_controller.cambiar_contrasena(
        contrasena_nueva=datos.contrasena_nueva,
        db=db,
        session_id=session_id,
        provisional=True
    )

# ============================
# CAMBIAR CONTRASEÑA DESDE PERFIL
# ============================

@router.post(
    "/perfil/contrasena",
    response_model=AdministradorContrasenaResponse
)
def cambiar_contrasena_perfil(
    datos: AdministradorContrasenaPerfil,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return administradores_controller.cambiar_contrasena(
        contrasena_nueva=datos.contrasena_nueva,
        contrasena_actual=datos.contrasena_actual,
        db=db,
        session_id=session_id,
        provisional=False
    )

# Integración del reto, HMAC y sesiones conservando las rutas del ZIP.
from fastapi import APIRouter, Depends

from sqlalchemy.orm import Session

from controllers.autenticacion_controller import AutenticacionController

from controllers.sesiones_controller import SesionesController

from db.sql import obtener_db

from schemas.cifrado_schema import PeticionCifrada, PeticionLoginCifrada, RespuestaCifrada

from schemas.peticiones import SolicitudReto

autenticacion = AutenticacionController()

@router.post('/registro/', response_model=RespuestaCifrada)
def integracion_registrar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Procesa primero la sesión y el cifrado antes de delegar esta operación.
    return SesionesController().procesar_peticion(datos, db, 'registrar_administrador')

@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'administrador', datos.id_cliente)

@router.post('/login/', response_model=RespuestaCifrada)
def integracion_login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'administrador', datos)

from schemas.cifrado_schema import PeticionCifrada

from controllers.sesiones_controller import SesionesController

@router.post('/listar_administradores', response_model=RespuestaCifrada)
def integracion_listar_administradores(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'administradores')

@router.post('/por-correo', response_model=RespuestaCifrada)
def integracion_consultar_administrador(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'administrador_por_correo')

@router.post('/perfil', response_model=RespuestaCifrada)
def integracion_consultar_perfil(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'perfil_administrador')

@router.patch('/perfil', response_model=RespuestaCifrada)
def integracion_actualizar_perfil(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'actualizar_perfil')

@router.patch('/master/administradores/{id_pub}/activo', response_model=RespuestaCifrada)
def integracion_cambiar_estado(datos: PeticionCifrada, id_pub: int, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'estado_administrador', id_pub)

@router.post('/cambiar-contrasena', response_model=RespuestaCifrada)
def integracion_contrasena_inicial(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'contrasena_inicial')

@router.post('/perfil/contrasena', response_model=RespuestaCifrada)
def integracion_cambiar_contrasena(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'cambiar_contrasena')

from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
