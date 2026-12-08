from db.mysql.repositorio import Identidad, RepositorioIdentidades
from controllers.registro_controller import RegistroEntidades
from cryptography.exceptions import InvalidTag
from seguridad.cifrado import ProtectorLlaves, config, contexto_identidad
from seguridad.confianza import Confianza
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
    AplicacionResponse,
    AplicacionActualizarRequest,
    AplicacionActivoActualizar,
    AplicacionActivoResponse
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
        # Solo el máster registra aplicaciones. El alta (ids emitidos por la RoT, llave sellada, activación)
        # la hace RegistroEntidades igual que con un dispositivo.
        administrador = administradores_controller.validar_master(session_id, db)
        responsable = session_id if isinstance(session_id, Identidad) else \
            RepositorioIdentidades(db).componer('administrador', administrador)
        resultado = RegistroEntidades.aplicacion(datos, db, responsable)
        fila = db.execute(
            self.consulta_aplicaciones().where(Aplicacion.id_pub == resultado['id_pub'])
        ).mappings().first()
        return AplicacionResponse(**dict(fila))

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


    # ============================
    # ACTUALIZAR APLICACION
    # ============================

    def actualizar_aplicacion(
        self,
        id_pub: int,
        datos: AplicacionActualizarRequest,
        db: Session,
        session_id: str | None
    ) -> AplicacionResponse:

        # Verificar permisos de administrador master.
        administradores_controller.validar_master(
            session_id,
            db
        )

        try:

            # Buscar la aplicación por su identificador público.
            aplicacion = db.scalar(
                select(Aplicacion).where(
                    Aplicacion.id_pub == id_pub
                )
            )

            if aplicacion is None:
                raise HTTPException(
                    status_code=404,
                    detail="Aplicación no encontrada"
                )

            # Recuperar el registro de información.
            info = db.get(
                AplicacionInfo,
                aplicacion.id_priv
            )

            if info is None:
                raise HTTPException(
                    status_code=404,
                    detail="Información de la aplicación no encontrada"
                )

            # Nombre y origen están sellados: la llave se abre con el estado ANTERIOR y se re-sella al final.
            entidad = RepositorioIdentidades(db).componer('aplicacion', aplicacion)
            if entidad is not None and entidad.llave:
                # Una aplicación revocada conserva su llave cifrada: se abre igual, sin exigir que esté activa.
                llave = Confianza.llave(entidad) if aplicacion.activo else ProtectorLlaves(
                    config.maestra).abrir(entidad.llave, contexto_identidad(entidad))
            else:
                llave = None

            # ============================
            # ACTUALIZAR NOMBRE
            # ============================

            if "nombre" in datos.model_fields_set:
                info.nombre = datos.nombre

            # ============================
            # ACTUALIZAR ORIGEN CORS
            # ============================

            if "origen_cors" in datos.model_fields_set:

                if datos.origen_cors is not None:

                    origen_existente = db.scalar(
                        select(AplicacionInfo.id_priv)
                        .where(
                            AplicacionInfo.origen_cors
                            == datos.origen_cors,
                            AplicacionInfo.id_priv
                            != aplicacion.id_priv
                        )
                        .limit(1)
                    )

                    if origen_existente is not None:
                        raise HTTPException(
                            status_code=409,
                            detail="El origen CORS ya está registrado"
                        )

                info.origen_cors = datos.origen_cors

            # Enviar las modificaciones a MySQL.
            db.flush()

            # Re-sella la MISMA llave con los datos nuevos (misma transacción). Una aplicación revocada
            # conserva su llave cifrada: se abre sin exigir que esté activa.
            if llave is not None:
                Confianza(db).resellar(entidad, llave)

            # Recuperar el resultado usando la consulta existente.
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
                    detail="No se pudo recuperar la aplicación"
                )

            resultado = AplicacionResponse(
                **dict(fila)
            )

            db.commit()

            return resultado

        except InvalidTag:

            db.rollback()
            raise HTTPException(
                status_code=401,
                detail="La identidad de la aplicación no se pudo verificar"
            ) from None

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
                detail="No se pudo actualizar la aplicación"
            ) from error

    # ============================
    # CAMBIAR ESTADO DE APLICACION
    # ============================

    def cambiar_estado_aplicacion(
        self,
        id_pub: int,
        datos: AplicacionActivoActualizar,
        db: Session,
        session_id: str | None
    ) -> AplicacionActivoResponse:

        # Solo el administrador master puede cambiar el estado.
        administradores_controller.validar_master(
            session_id,
            db
        )

        try:

            # Buscar la aplicación por su ID público.
            aplicacion = db.scalar(
                select(Aplicacion).where(
                    Aplicacion.id_pub == id_pub
                )
            )

            if aplicacion is None:
                raise HTTPException(
                    status_code=404,
                    detail="Aplicación no encontrada"
                )

            # Actualizar mediante SQLAlchemy ORM.
            aplicacion.activo = int(datos.activo)

            resultado = AplicacionActivoResponse(
                id_pub=aplicacion.id_pub,
                activo=bool(aplicacion.activo)
            )

            db.commit()

            return resultado

        except HTTPException:

            db.rollback()
            raise

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudo actualizar el estado de la aplicación"
            ) from error

aplicaciones_controller = AplicacionesController()