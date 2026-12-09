from fastapi import APIRouter, Depends

from controllers.verificacion_frontend_controller import verificar_frontend
from schemas.verificacion_frontend_schema import VerificacionFrontendResponse


router = APIRouter()


@router.post(
    "/verificar",
    response_model=VerificacionFrontendResponse,
)
def verificar_paquete_frontend(
    verificacion: VerificacionFrontendResponse = Depends(verificar_frontend),
):
    return verificacion
