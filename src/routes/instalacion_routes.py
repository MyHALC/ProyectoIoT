from fastapi import (
    APIRouter,
    Depends,
    Request
)

from sqlalchemy.orm import Session

from db.mysql.connection import obtener_db

from db.redis.session_repository import SESSION_COOKIE

from controllers.instalacion_controller import (
    instalacion_controller
)

from schemas.instalacion_schema import (
    InstalacionActualizar,
    InstalacionResponse
)


router = APIRouter()


# ============================
# CONSULTAR INSTALACIÓN
# ============================

@router.get(
    "/",
    response_model=InstalacionResponse
)
def consultar_instalacion(
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return instalacion_controller.consultar_instalacion(
        session_id,
        db
    )


# ============================
# ACTUALIZAR INSTALACIÓN
# ============================

@router.patch(
    "/",
    response_model=InstalacionResponse
)
def actualizar_instalacion(
    datos: InstalacionActualizar,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return instalacion_controller.actualizar_instalacion(
        datos,
        session_id,
        db
    )

# Adaptadores: las rutas delegan en los controladores y métodos del ZIP.
from fastapi import Request, Response
from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from schemas.cifrado_schema import PeticionLoginCifrada, PeticionLoginFrontend, PeticionCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto
from db.mysql.connection import obtener_db

@router.post('/', response_model=RespuestaCifrada)
def integracion_consulta(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'consultar_instalacion', id_cookie=request.cookies.get('iot_sid'))

@router.patch('/', response_model=RespuestaCifrada)
def integracion_actualizar(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'actualizar_instalacion', id_cookie=request.cookies.get('iot_sid'))


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
