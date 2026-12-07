from fastapi import Response
from controllers.autenticacion_controller import AutenticacionController
from schemas.cifrado_schema import PeticionLoginFrontend, RespuestaCifrada
from schemas.peticiones import SolicitudReto
from fastapi import (
    APIRouter,
    Depends,
    Request,
    Query
)

from sqlalchemy.orm import Session

from db.mysql.connection import obtener_db

from controllers.aplicaciones_controller import (
    aplicaciones_controller
)

from schemas.aplicacion_schema import (
    AplicacionRegistroRequest,
    AplicacionResponse,
    AplicacionActualizarRequest,
    AplicacionActivoActualizar,
    AplicacionActivoResponse
)

from db.redis.session_repository import SESSION_COOKIE


router = APIRouter()


# ============================
# REGISTRAR APLICACION
# ============================

@router.post(
    "/registro",
    status_code=201,
    response_model=AplicacionResponse
)
def registrar_aplicacion(
    datos: AplicacionRegistroRequest,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return aplicaciones_controller.registrar_aplicacion(
        datos,
        db,
        session_id
    )


# ============================
# LISTAR APLICACIONES
# ============================

@router.get(
    "/listar_aplicaciones",
    response_model=list[AplicacionResponse]
)
def listar_aplicaciones(
    request: Request,
    limite: int = Query(
        default=50,
        ge=1,
        le=100
    ),
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return aplicaciones_controller.listar_aplicaciones(
        db,
        session_id,
        limite
    )


# ============================
# CONSULTAR APLICACION
# ============================

@router.get(
    "/{id_pub}",
    response_model=AplicacionResponse
)
def consultar_aplicacion(
    id_pub: int,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return aplicaciones_controller.consultar_aplicacion(
        id_pub,
        db,
        session_id
    )

# ============================
# ACTUALIZAR APLICACION
# ============================

@router.patch(
    "/{id_pub}",
    response_model=AplicacionResponse
)
def actualizar_aplicacion(
    id_pub: int,
    datos: AplicacionActualizarRequest,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return aplicaciones_controller.actualizar_aplicacion(
        id_pub,
        datos,
        db,
        session_id
    )

# ============================
# CAMBIAR ESTADO DE APLICACION
# ============================

@router.patch(
    "/{id_pub}/activo",
    response_model=AplicacionActivoResponse
)
def cambiar_estado_aplicacion(
    id_pub: int,
    datos: AplicacionActivoActualizar,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return aplicaciones_controller.cambiar_estado_aplicacion(
        id_pub,
        datos,
        db,
        session_id
    )

@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return AutenticacionController().reto(db, 'aplicacion', datos.id_cliente)

@router.post('/autenticar/', response_model=RespuestaCifrada)
def integracion_login(datos: PeticionLoginFrontend, response: Response, db: Session = Depends(obtener_db)):
    return AutenticacionController().iniciar(db, 'aplicacion', datos, response)
