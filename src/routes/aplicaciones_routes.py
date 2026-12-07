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

# Adaptadores: las rutas delegan en los controladores y métodos del ZIP.
from fastapi import Request, Response
from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from schemas.cifrado_schema import PeticionLoginCifrada, PeticionLoginFrontend, PeticionCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto
from db.mysql.connection import obtener_db

@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return AutenticacionController().reto(db, 'aplicacion', datos.id_cliente)

@router.post('/autenticar/', response_model=RespuestaCifrada)
def integracion_login(datos: PeticionLoginFrontend, response: Response, db: Session = Depends(obtener_db)):
    return AutenticacionController().iniciar(db, 'aplicacion', datos, response)

@router.post('/registro', response_model=RespuestaCifrada)
def integracion_registro(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'registrar_aplicacion', id_cookie=request.cookies.get('iot_sid'))

@router.post('/listar_aplicaciones', response_model=RespuestaCifrada)
def integracion_listado(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'aplicaciones', id_cookie=request.cookies.get('iot_sid'))

@router.post('/{id_pub}', response_model=RespuestaCifrada)
def integracion_por_id(id_pub: int, datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'aplicacion_por_id', id_requerido=id_pub, id_cookie=request.cookies.get('iot_sid'))

@router.patch('/{id_pub}', response_model=RespuestaCifrada)
def integracion_actualizar(id_pub: int, datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'actualizar_aplicacion', id_requerido=id_pub, id_cookie=request.cookies.get('iot_sid'))

@router.patch('/{id_pub}/activo', response_model=RespuestaCifrada)
def integracion_estado(id_pub: int, datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'estado_aplicacion', id_requerido=id_pub, id_cookie=request.cookies.get('iot_sid'))


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)

router.routes.sort(key=lambda r: '{' in r.path)
