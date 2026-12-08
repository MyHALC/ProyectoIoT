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

# Integración del reto, HMAC y sesiones conservando las rutas del ZIP.
from fastapi import APIRouter, Depends

from sqlalchemy.orm import Session

from controllers.registros_iot_controller import RegistrosIoTController

from controllers.sesiones_controller import SesionesController

from db.sql import obtener_db

from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada

controller = SesionesController()

@router.get('/conexion')
def integracion_conexion():
    return RegistrosIoTController.conexion()

@router.post('/', response_model=RespuestaCifrada, status_code=201)
def integracion_registrar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Exige una sesión válida y una petición cifrada para registrar la lectura.
    return controller.procesar_peticion(datos, db, 'registrar_lectura')

@router.post('/ultimo', response_model=RespuestaCifrada)
def integracion_ultima(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Reconstruye la petición de sesión antes de consultar la lectura.
    return controller.procesar_peticion(datos, db, 'ultima_lectura')

from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
