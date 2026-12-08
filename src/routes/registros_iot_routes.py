from typing import Annotated

from fastapi import APIRouter, Query

from controllers.registros_iot_controller import (
    verificar_conexion_mongo,
    registrar_datos_iot,
    obtener_ultimo_registro
)

from schemas.registro_iot_schema import (
    RegistroIoTEntrada,
    RegistroIoTConsulta,
    RegistroIoTResponse,
    MongoConexionResponse
)


router = APIRouter()


# ===============================
# VERIFICAR CONEXIÓN
# ===============================

@router.get(
    "/conexion",
    response_model=MongoConexionResponse
)
def consultar_conexion():

    return verificar_conexion_mongo()


# ===============================
# REGISTRAR DATOS
# ===============================

@router.post(
    "/",
    response_model=RegistroIoTResponse,
    status_code=201
)
def crear_registro(
    datos: RegistroIoTEntrada
):

    return registrar_datos_iot(datos)


# ===============================
# CONSULTAR ÚLTIMO REGISTRO
# ===============================

@router.get(
    "/ultimo",
    response_model=RegistroIoTResponse
)
def consultar_ultimo_registro(
    datos: Annotated[
        RegistroIoTConsulta,
        Query()
    ]
):

    return obtener_ultimo_registro(datos)
from fastapi import Depends
from sqlalchemy.orm import Session


# Adaptadores: las rutas delegan en los controladores y métodos del ZIP.
from fastapi import Request, Response
from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from schemas.cifrado_schema import PeticionLoginCifrada, PeticionLoginFrontend, PeticionCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto
from db.mysql.connection import obtener_db

@router.post('/', response_model=RespuestaCifrada)
def integracion_registrar(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'registrar_lectura', id_cookie=request.cookies.get('iot_sid'))

@router.post('/ultimo', response_model=RespuestaCifrada)
def integracion_ultima(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'ultima_lectura', id_cookie=request.cookies.get('iot_sid'))


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
