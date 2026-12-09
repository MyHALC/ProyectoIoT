from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada
from controllers.sesiones_controller import SesionesController

router = APIRouter()
controller = SesionesController()


@router.post('/', response_model=RespuestaCifrada)
def consultar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return controller.procesar_peticion(datos, db, 'consultar_instalacion')


@router.patch('/', response_model=RespuestaCifrada)
def actualizar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return controller.procesar_peticion(datos, db, 'actualizar_instalacion')
