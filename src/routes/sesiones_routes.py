from fastapi import (
    APIRouter,
    Request,
    Response
)

from controllers.sesiones_controller import (
    sesiones_controller
)

from db.redis.session_repository import (
    SESSION_COOKIE,
    COOKIE_PATH
)


router = APIRouter()


# ============================
# CONSULTAR SESIÓN ACTUAL
# ============================

@router.get("/actual")
def consultar_sesion(
    request: Request
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return sesiones_controller.consultar_sesion(
        session_id
    )


# ============================
# CERRAR SESIÓN
# ============================

@router.post("/cerrar")
def cerrar_sesion(
    request: Request,
    response: Response
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    resultado = sesiones_controller.cerrar_sesion(
        session_id
    )

    response.delete_cookie(
        key=SESSION_COOKIE,
        path=COOKIE_PATH
    )

    return resultado

# Integración del reto, HMAC y sesiones conservando las rutas del ZIP.
from fastapi import APIRouter, Depends

from sqlalchemy.orm import Session

from controllers.sesiones_controller import SesionesController

from db.sql import obtener_db

from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada

comunicacion = APIRouter()

controller = SesionesController()

@comunicacion.post('/', response_model=RespuestaCifrada)
def integracion_procesar_peticion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Delega recuperación, descifrado, validación, acción y respuesta.
    return controller.procesar_peticion(datos, db)

@router.post('/actual', response_model=RespuestaCifrada)
def integracion_consultar_sesion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Solo permite consultar la sesión mediante una petición cifrada.
    return controller.procesar_peticion(datos, db, 'sesion_actual')

@router.post('/cerrar', response_model=RespuestaCifrada)
def integracion_cerrar_sesion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Solo permite cerrar la sesión mediante una petición cifrada.
    return controller.procesar_peticion(datos, db, 'salir')

from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
