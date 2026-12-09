"""Endpoints de registro:  POST /api/{quien}/registro/{entidad}

  quien   = quién registra. Hoy solo `admin`: el prefijo es FIJO y el servidor comprueba que la sesión
            cifrada sea de un administrador (tipo_requerido). El nombre de una persona concreta nunca va
            en la URL: la identidad sale de la sesión, no de lo que diga el cliente.
  registro = la operación.
  entidad  = qué se registra: usuario | administrador | dispositivo | aplicacion (un endpoint por entidad).

El administrador máster NO tiene otros endpoints: es un administrador con es_master = 1 y el servidor
lo comprueba (validar_master: indicador + vínculo con la instalación). Registrar administradores y
aplicaciones exige máster; usuarios y dispositivos, cualquier administrador activo.

Cada endpoint solo acepta SU acción (accion_requerida), así que no se puede registrar por el endpoint
genérico /api/comunicacion/. Todos reciben el paquete cifrado del protocolo de sesión.
"""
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
