from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, PeticionLoginCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto

router = APIRouter()
autenticacion = AutenticacionController()


@router.post('/registro/', response_model=RespuestaCifrada)
def registrar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Procesa primero la sesión y el cifrado antes de delegar esta operación.
    return SesionesController().procesar_peticion(datos, db, 'registrar_dispositivo')


@router.post('/reto/')
def reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'dispositivo', datos.id_cliente)


@router.post('/autenticar/', response_model=RespuestaCifrada)
def login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'dispositivo', datos)


# Operaciones nuevas del ZIP: conservan nuestro canal cifrado y anti-reenvio.
from schemas.cifrado_schema import PeticionCifrada
from controllers.sesiones_controller import SesionesController


@router.post('/por-id', response_model=RespuestaCifrada)
def consultar_dispositivo(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivo_por_id')


@router.post('/por-administrador', response_model=RespuestaCifrada)
def consultar_por_administrador(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivos_por_admin')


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

@router.post('/registro/', response_model=RespuestaCifrada)
def integracion_registro(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'registrar_dispositivo', id_cookie=request.cookies.get('iot_sid'))

@router.post('/por-id', response_model=RespuestaCifrada)
def integracion_por_id(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivo_por_id', id_cookie=request.cookies.get('iot_sid'))

@router.post('/por-administrador', response_model=RespuestaCifrada)
def integracion_por_admin(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivos_por_admin', id_cookie=request.cookies.get('iot_sid'))


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
