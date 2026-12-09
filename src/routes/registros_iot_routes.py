from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from controllers.registros_iot_controller import RegistrosIoTController
from controllers.sesiones_controller import SesionesController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada


router = APIRouter()
controller = SesionesController()


@router.get('/conexion')
def conexion():
    return RegistrosIoTController.conexion()


@router.post('/', response_model=RespuestaCifrada, status_code=201)
def registrar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Exige una sesión válida y una petición cifrada para registrar la lectura.
    return controller.procesar_peticion(datos, db, 'registrar_lectura')


@router.post('/ultimo', response_model=RespuestaCifrada)
def ultima(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Reconstruye la petición de sesión antes de consultar la lectura.
    return controller.procesar_peticion(datos, db, 'ultima_lectura')


# Estas consultas viajan cifradas, igual que registrar y consultar la última lectura.
@router.post('/historial', response_model=RespuestaCifrada)
def historial(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return controller.procesar_peticion(datos, db, 'historial_lecturas')


@router.post('/resumen', response_model=RespuestaCifrada)
def resumen(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return controller.procesar_peticion(datos, db, 'resumen_lecturas')


@router.post('/alertas', response_model=RespuestaCifrada)
def alertas(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return controller.procesar_peticion(datos, db, 'alertas_lecturas')


@router.post('/consumo', response_model=RespuestaCifrada)
def consumo(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return controller.procesar_peticion(datos, db, 'consumo_lecturas')
