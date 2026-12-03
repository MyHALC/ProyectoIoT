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
