from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from db.mysql.connection import obtener_db

from controllers.dispositivos_controller import (
    dispositivos_controller
)

from schemas.dispositivo_schema import (
    DispositivoRegistroRequest,
    DispositivoConsultaID,
    DispositivoConsultaAdministrador,
    DispositivoListado,
    DispositivoResponse,
    DispositivoRegistroResponse
)


router = APIRouter()


# ============================
# REGISTRAR DISPOSITIVO
# ============================

@router.post(
    "/registro/",
    status_code=201,
    response_model=DispositivoRegistroResponse
)
def registrar_dispositivo(
    datos: DispositivoRegistroRequest,
    db: Session = Depends(obtener_db)
):

    return dispositivos_controller.registrar_dispositivo(
        datos, db
    )


# ============================
# CONSULTAR POR ID
# ============================

@router.get(
    "/por-id",
    response_model=DispositivoResponse
)
def consultar_dispositivo(
    datos: Annotated[
        DispositivoConsultaID,
        Query()
    ],
    db: Session = Depends(obtener_db)
):

    return dispositivos_controller.obtener_dispositivo_por_id(
        datos, db
    )


# ============================
# CONSULTAR POR ADMINISTRADOR
# ============================

@router.get(
    "/por-administrador",
    response_model=list[DispositivoResponse]
)
def consultar_dispositivos_administrador(
    datos: Annotated[
        DispositivoConsultaAdministrador,
        Query()
    ],
    db: Session = Depends(obtener_db)
):

    return dispositivos_controller.obtener_dispositivos_administrador(
        datos, db
    )


# ============================
# LISTAR DISPOSITIVOS
# ============================

@router.get(
    "/",
    response_model=list[DispositivoResponse]
)
def listar_dispositivos(
    datos: Annotated[
        DispositivoListado,
        Query()
    ],
    db: Session = Depends(obtener_db)
):

    return dispositivos_controller.listar_dispositivos(
        datos, db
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
    return SesionesController().procesar_peticion(datos, db, 'registrar_dispositivo')

@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'dispositivo', datos.id_cliente)

@router.post('/autenticar/', response_model=RespuestaCifrada)
def integracion_login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'dispositivo', datos)

from schemas.cifrado_schema import PeticionCifrada

from controllers.sesiones_controller import SesionesController

@router.post('/por-id', response_model=RespuestaCifrada)
def integracion_consultar_dispositivo(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivo_por_id')

@router.post('/por-administrador', response_model=RespuestaCifrada)
def integracion_consultar_por_administrador(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivos_por_admin')

from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
