from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from controllers.sesiones_controller import sesiones_controller
from db.mysql.connection import obtener_db
from db.redis.session_repository import COOKIE_PATH, SESSION_COOKIE
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada


router = APIRouter()
comunicacion = APIRouter()


# Consultar y cerrar sesión también reciben el paquete cifrado de comunicación.
@router.post('/actual', response_model=RespuestaCifrada)
def integracion_actual(
    datos: PeticionCifrada,
    request: Request,
    db: Session = Depends(obtener_db),
):
    return sesiones_controller.procesar_peticion(
        datos, db, 'sesion_actual', id_cookie=request.cookies.get(SESSION_COOKIE)
    )


@router.post('/cerrar', response_model=RespuestaCifrada)
def integracion_cerrar(
    datos: PeticionCifrada,
    request: Request,
    response: Response,
    db: Session = Depends(obtener_db),
):
    resultado = sesiones_controller.procesar_peticion(
        datos, db, 'salir', id_cookie=request.cookies.get(SESSION_COOKIE)
    )
    # La respuesta ya está cifrada; elimina solo la cookie auxiliar del navegador.
    response.delete_cookie(SESSION_COOKIE, path=COOKIE_PATH)
    return resultado


@comunicacion.post('/', response_model=RespuestaCifrada)
def integracion_comunicacion(
    datos: PeticionCifrada,
    request: Request,
    db: Session = Depends(obtener_db),
):
    return sesiones_controller.procesar_peticion(
        datos, db, id_cookie=request.cookies.get(SESSION_COOKIE)
    )


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
