from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from db.redis.session_repository import SESSION_COOKIE
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, PeticionLoginCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto

router = APIRouter()
autenticacion = AutenticacionController()


@router.post('/registro/', response_model=RespuestaCifrada)
def registrar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'registrar_aplicacion')


@router.post('/reto/')
def reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'aplicacion', datos.id_cliente)


@router.post('/login/', response_model=RespuestaCifrada)
def login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'aplicacion', datos)


# Gestión de aplicaciones (solo máster): mismo canal cifrado y anti-reenvío.
# Las rutas con parámetro van al final para no tapar a las fijas.
@router.post('/listar_aplicaciones', response_model=RespuestaCifrada)
def listar(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(
        datos, db, 'aplicaciones', id_cookie=request.cookies.get(SESSION_COOKIE))


@router.post('/{id_pub}', response_model=RespuestaCifrada)
def consultar(id_pub: int, datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(
        datos, db, 'aplicacion_por_id', id_requerido=id_pub, id_cookie=request.cookies.get(SESSION_COOKIE))


@router.patch('/{id_pub}', response_model=RespuestaCifrada)
def actualizar(id_pub: int, datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(
        datos, db, 'actualizar_aplicacion', id_requerido=id_pub, id_cookie=request.cookies.get(SESSION_COOKIE))


@router.patch('/{id_pub}/activo', response_model=RespuestaCifrada)
def cambiar_estado(id_pub: int, datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(
        datos, db, 'estado_aplicacion', id_requerido=id_pub, id_cookie=request.cookies.get(SESSION_COOKIE))
