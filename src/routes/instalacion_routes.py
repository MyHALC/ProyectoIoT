from fastapi import (
    APIRouter,
    Depends,
    Request
)

from sqlalchemy.orm import Session

from db.mysql.connection import obtener_db

from db.redis.session_repository import SESSION_COOKIE

from controllers.instalacion_controller import (
    instalacion_controller
)

from schemas.instalacion_schema import (
    InstalacionActualizar,
    InstalacionResponse
)


router = APIRouter()


# ============================
# CONSULTAR INSTALACIÓN
# ============================

@router.get(
    "/",
    response_model=InstalacionResponse
)
def consultar_instalacion(
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return instalacion_controller.consultar_instalacion(
        session_id,
        db
    )


# ============================
# ACTUALIZAR INSTALACIÓN
# ============================

@router.patch(
    "/",
    response_model=InstalacionResponse
)
def actualizar_instalacion(
    datos: InstalacionActualizar,
    request: Request,
    db: Session = Depends(obtener_db)
):

    session_id = request.cookies.get(
        SESSION_COOKIE
    )

    return instalacion_controller.actualizar_instalacion(
        datos,
        session_id,
        db
    )