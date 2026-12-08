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

# Adaptadores: las rutas delegan en los controladores y métodos del ZIP.
from fastapi import Request, Response
from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from schemas.cifrado_schema import PeticionLoginCifrada, PeticionLoginFrontend, PeticionCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto
from db.mysql.connection import obtener_db

@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return AutenticacionController().reto(db, 'dispositivo', datos.id_cliente)

@router.post('/autenticar/', response_model=RespuestaCifrada)
def integracion_login(datos: PeticionLoginCifrada, response: Response, db: Session = Depends(obtener_db)):
    return AutenticacionController().iniciar(db, 'dispositivo', datos, response)

@router.post('/por-id', response_model=RespuestaCifrada)
def integracion_por_id(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivo_por_id', id_cookie=request.cookies.get('iot_sid'))

@router.post('/por-administrador', response_model=RespuestaCifrada)
def integracion_por_admin(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivos_por_admin', id_cookie=request.cookies.get('iot_sid'))


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
