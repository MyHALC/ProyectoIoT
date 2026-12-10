from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from controllers.consumo_disp_controller import consumo_disp_controller
from controllers.sesiones_controller import SesionesController
from db.redis.session_repository import SESSION_COOKIE
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada
from schemas.consumo_disp_schema import ConsumoDispConsulta, ConsumoDispResponse


router = APIRouter()
controller = SesionesController()


@router.get("/", response_model=ConsumoDispResponse)
def consumir_info_dispositivos(
    request: Request,
    datos: Annotated[ConsumoDispConsulta, Query()],
    db: Session = Depends(obtener_db),
):
    return consumo_disp_controller.consumir_info_dispositivos(
        datos=datos,
        session_id=request.cookies.get(SESSION_COOKIE),
        db=db,
    )


@router.post("/", response_model=RespuestaCifrada)
def consumir_desde_sesion(
    datos: PeticionCifrada,
    db: Session = Depends(obtener_db),
):
    return controller.procesar_peticion(datos, db, "consumo_info_disp")
