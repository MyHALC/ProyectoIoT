from fastapi import HTTPException

from redis.exceptions import RedisError

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from db.mysql.models import (
    Administrador,
    Instalacion
)

from db.redis.session_repository import obtener_sesion

from schemas.instalacion_schema import (
    InstalacionActualizar,
    InstalacionResponse
)


class InstalacionController:

    # ============================
    # VALIDAR ADMINISTRADOR MASTER
    # ============================

    def validar_master(
        self,
        session_id: str | None,
        db: Session
    ) -> Administrador:

        if not session_id:
            raise HTTPException(
                status_code=401,
                detail="No existe una sesión activa"
            )

        try:
            sesion = obtener_sesion(session_id)

        except RedisError as error:
            raise HTTPException(
                status_code=503,
                detail="Redis no está disponible"
            ) from error

        if sesion is None:
            raise HTTPException(
                status_code=401,
                detail="Sesión inválida o expirada"
            )

        # La sesión debe pertenecer
        # a un administrador.
        if sesion["tipo_cuenta"] != "administrador":
            raise HTTPException(
                status_code=403,
                detail="Se requiere una cuenta de administrador"
            )

        # ============================
        # VERIFICACIÓN ORM
        # ============================

        administrador = db.scalar(
            select(Administrador).where(
                Administrador.id_pub == sesion["id_pub"],
                Administrador.activo == 1,
                Administrador.es_master == 1
            )
        )

        if administrador is None:
            raise HTTPException(
                status_code=403,
                detail="Se requieren permisos de administrador master"
            )

        return administrador

    # ============================
    # CONSULTAR INSTALACIÓN
    # ============================

    def consultar_instalacion(
        self,
        session_id: str | None,
        db: Session
    ) -> InstalacionResponse:

        administrador = self.validar_master(
            session_id,
            db
        )

        instalacion = db.get(
            Instalacion,
            1
        )

        if instalacion is None:
            raise HTTPException(
                status_code=404,
                detail="La instalación no está inicializada"
            )

        # Verificar que sea el master
        # asociado a la instalación.
        if (
            instalacion.id_priv_admin_master
            != administrador.id_priv
        ):
            raise HTTPException(
                status_code=403,
                detail="El administrador no está vinculado a la instalación"
            )

        return InstalacionResponse.model_validate(
            instalacion
        )

    # ============================
    # ACTUALIZAR INSTALACIÓN
    # ============================

    def actualizar_instalacion(
        self,
        datos: InstalacionActualizar,
        session_id: str | None,
        db: Session
    ) -> InstalacionResponse:

        administrador = self.validar_master(
            session_id,
            db
        )

        instalacion = db.get(
            Instalacion,
            1
        )

        if instalacion is None:
            raise HTTPException(
                status_code=404,
                detail="La instalación no está inicializada"
            )

        if (
            instalacion.id_priv_admin_master
            != administrador.id_priv
        ):
            raise HTTPException(
                status_code=403,
                detail="El administrador no está vinculado a la instalación"
            )

        # ============================
        # ÚNICO CAMPO MODIFICABLE
        # ============================

        instalacion.instalacion_asegurada = int(
            datos.instalacion_asegurada
        )

        try:
            db.commit()
            db.refresh(instalacion)

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudo actualizar la instalación"
            ) from error

        return InstalacionResponse.model_validate(
            instalacion
        )


instalacion_controller = InstalacionController()