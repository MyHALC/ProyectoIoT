from controllers.autenticacion_controller import AutenticacionController
from schemas.cifrado_schema import PeticionLoginFrontend, RespuestaCifrada
from schemas.peticiones import SolicitudReto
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

@router.post('/login/', response_model=RespuestaCifrada)
def validar_administrador(datos: PeticionLoginFrontend, response: Response, db: Session = Depends(obtener_db)):
    return AutenticacionController().iniciar(db, 'administrador', datos, response)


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


@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return AutenticacionController().reto(db, 'administrador', datos.id_cliente)
