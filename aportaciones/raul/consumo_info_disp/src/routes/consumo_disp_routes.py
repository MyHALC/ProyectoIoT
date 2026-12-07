from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from controllers.sesiones_controller import SesionesController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada


router = APIRouter()
controller = SesionesController()


@router.post("/", response_model=RespuestaCifrada)
def consumir_info_dispositivos(
    datos: PeticionCifrada,
    db: Session = Depends(obtener_db),
):
    return controller.procesar_peticion(datos, db, "consumo_info_disp")
