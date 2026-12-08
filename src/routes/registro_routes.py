
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from controllers.sesiones_controller import SesionesController
from db.mysql.connection import obtener_db
from db.redis.session_repository import SESSION_COOKIE
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada

router = APIRouter()


def _registrar(accion, datos, request, db):
    return SesionesController().procesar_peticion(
        datos, db, accion, id_cookie=request.cookies.get(SESSION_COOKIE), tipo_requerido='administrador')


@router.post('/usuario', response_model=RespuestaCifrada)
def integracion_registro_usuario(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return _registrar('registrar_usuario', datos, request, db)


@router.post('/administrador', response_model=RespuestaCifrada)
def integracion_registro_administrador(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return _registrar('registrar_administrador', datos, request, db)


@router.post('/dispositivo', response_model=RespuestaCifrada)
def integracion_registro_dispositivo(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return _registrar('registrar_dispositivo', datos, request, db)


@router.post('/aplicacion', response_model=RespuestaCifrada)
def integracion_registro_aplicacion(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return _registrar('registrar_aplicacion', datos, request, db)
