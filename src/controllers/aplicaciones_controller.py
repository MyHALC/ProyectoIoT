import secrets

from fastapi import HTTPException

from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.exc import (
    IntegrityError,
    SQLAlchemyError
)

from controllers.administradores_controller import (
    administradores_controller
)

from db.mysql.models import (
    Aplicacion,
    AplicacionInfo,
    AplicacionSeguridad,
    AplicacionRegistrada
)

from schemas.aplicacion_schema import (
    AplicacionRegistroRequest,
    AplicacionResponse
)


class AplicacionesController:

    # ============================
    # GENERAR IDENTIFICADOR PUBLICO
    # ============================

    @staticmethod
    def generar_id_pub() -> int:

        return secrets.randbelow(4294967295) + 1

    # ============================
    # CONSULTA GENERAL
    # ============================

    def consulta_aplicaciones(self):

        return (
            select(
                Aplicacion.id_pub,
                AplicacionInfo.nombre,
                AplicacionInfo.tipo_app,
                AplicacionInfo.origen_cors,
                Aplicacion.activo,
                AplicacionRegistrada.fecha_registro
            )
            .select_from(Aplicacion)
            .join(
                AplicacionInfo,
                AplicacionInfo.id_priv
                == Aplicacion.id_priv
            )
            .outerjoin(
                AplicacionRegistrada,
                AplicacionRegistrada.id_priv_aplicacion
                == Aplicacion.id_priv
            )
        )

    # ============================
    # REGISTRAR APLICACION
    # ============================

    def registrar_aplicacion(
        self,
        datos: AplicacionRegistroRequest,
        db: Session,
        session_id: str | None
    ) -> AplicacionResponse:

        administrador = administradores_controller.validar_master(
            session_id,
            db
        )

        try:

            # Verificar que el origen no esté registrado.
            if datos.origen_cors is not None:

                origen_existente = db.scalar(
                    select(AplicacionInfo.id_priv).where(
                        AplicacionInfo.origen_cors
                        == datos.origen_cors
                    )
                )

                if origen_existente is not None:
                    raise HTTPException(
                        status_code=409,
                        detail="El origen CORS ya está registrado"
                    )

            # Generar un identificador público.
            id_pub = None

            for _ in range(10):

                candidato = self.generar_id_pub()

                existe = db.scalar(
                    select(Aplicacion.id_priv).where(
                        Aplicacion.id_pub == candidato
                    )
                )

                if existe is None:
                    id_pub = candidato
                    break

            if id_pub is None:
                raise HTTPException(
                    status_code=503,
                    detail="No fue posible generar el identificador"
                )

            # Crear registro principal.
            aplicacion = Aplicacion(
                id_pub=id_pub,
                activo=1
            )

            db.add(aplicacion)

            # MySQL genera id_priv automáticamente.
            db.flush()

            # Registrar información de la aplicación.
            info = AplicacionInfo(
                id_priv=aplicacion.id_priv,
                nombre=datos.nombre,
                tipo_app=datos.tipo_app,
                origen_cors=datos.origen_cors
            )

            # Seguridad pendiente de integración HMAC.
            seguridad = AplicacionSeguridad(
                id_priv=aplicacion.id_priv,
                llave_hmac_cifrada=None
            )

            # Registrar al administrador responsable.
            registro = AplicacionRegistrada(
                id_priv_admin=administrador.id_priv,
                id_priv_aplicacion=aplicacion.id_priv
            )

            db.add_all([
                info,
                seguridad,
                registro
            ])

            db.commit()

            # Recuperar la fecha generada por MySQL.
            db.refresh(registro)

            return AplicacionResponse(
                id_pub=aplicacion.id_pub,
                nombre=info.nombre,
                tipo_app=info.tipo_app,
                origen_cors=info.origen_cors,
                activo=bool(aplicacion.activo),
                fecha_registro=registro.fecha_registro
            )

        except HTTPException:

            db.rollback()
            raise

        except IntegrityError as error:

            db.rollback()

            raise HTTPException(
                status_code=409,
                detail="Conflicto con los datos de la aplicación"
            ) from error

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudo registrar la aplicación"
            ) from error

    # ============================
    # LISTAR APLICACIONES
    # ============================

    def listar_aplicaciones(
        self,
        db: Session,
        session_id: str | None,
        limite: int = 50
    ) -> list[AplicacionResponse]:

        administradores_controller.validar_master(
            session_id,
            db
        )

        try:

            consulta = (
                self.consulta_aplicaciones()
                .order_by(Aplicacion.id_pub)
                .limit(limite)
            )

            filas = db.execute(
                consulta
            ).mappings().all()

            return [
                AplicacionResponse(**dict(fila))
                for fila in filas
            ]

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudieron listar las aplicaciones"
            ) from error

    # ============================
    # CONSULTAR APLICACION
    # ============================

    def consultar_aplicacion(
        self,
        id_pub: int,
        db: Session,
        session_id: str | None
    ) -> AplicacionResponse:

        administradores_controller.validar_master(
            session_id,
            db
        )

        try:

            consulta = (
                self.consulta_aplicaciones()
                .where(
                    Aplicacion.id_pub == id_pub
                )
            )

            fila = db.execute(
                consulta
            ).mappings().first()

            if fila is None:
                raise HTTPException(
                    status_code=404,
                    detail="Aplicación no encontrada"
                )

            return AplicacionResponse(
                **dict(fila)
            )

        except HTTPException:
            db.rollback()
            raise

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudo consultar la aplicación"
            ) from error


aplicaciones_controller = AplicacionesController()