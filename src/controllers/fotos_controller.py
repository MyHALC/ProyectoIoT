import logging

from fastapi import HTTPException
from sqlalchemy.exc import SQLAlchemyError

from servicios.fotos import Fotos


logger = logging.getLogger(__name__)


class FotosController:

    # ============================
    # RECUPERAR CUENTA MEDIANTE ORM
    # ============================

    @staticmethod
    def _bloquear_persona(entidad, db):

        if entidad.tipo not in (
            'usuario',
            'administrador'
        ):
            raise HTTPException(
                403,
                detail='Operación no autorizada.'
            )

        fila = db.get(
            type(entidad.fila),
            entidad.id_priv,
            populate_existing=True,
            with_for_update=True
        )

        if fila is None:
            raise HTTPException(
                404,
                detail='Cuenta no encontrada.'
            )

        if not fila.activo:
            raise HTTPException(
                403,
                detail='La cuenta está desactivada.'
            )

        return fila

    # ============================
    # LIMPIAR FOTOGRAFIA ANTERIOR
    # ============================

    @staticmethod
    def _limpiar(entidad, referencia):

        if referencia is None:
            return

        try:

            Fotos.eliminar(
                entidad,
                referencia
            )

        except OSError:

            logger.warning(
                'No se pudo eliminar una fotografía anterior.'
            )

    # ============================
    # GUARDAR FOTOGRAFIA
    # ============================

    @classmethod
    def guardar(cls, entidad, contenido, db):

        try:

            fila = cls._bloquear_persona(
                entidad,
                db
            )

            foto_anterior = fila.foto_perfil

            # Guardar el archivo nuevo.
            referencia = Fotos.guardar(
                entidad,
                contenido
            )

            # Actualizar mediante SQLAlchemy ORM.
            fila.foto_perfil = referencia

            resultado = {
                'foto_perfil': referencia,
                'foto': Fotos.version(entidad)
            }

            db.commit()

        except (ValueError, HTTPException):

            db.rollback()
            raise

        except (SQLAlchemyError, OSError):

            db.rollback()

            raise HTTPException(
                503,
                detail='No se pudo guardar la fotografía.'
            ) from None

        # Eliminar la foto anterior únicamente
        # después de confirmar la transacción.
        cls._limpiar(entidad, foto_anterior)

        return resultado

    # ============================
    # ELIMINAR FOTOGRAFIA
    # ============================

    @classmethod
    def eliminar(cls, entidad, db):

        try:

            fila = cls._bloquear_persona(
                entidad,
                db
            )

            foto_anterior = fila.foto_perfil

            # Restablecer la referencia en MySQL.
            fila.foto_perfil = None

            db.commit()

        except HTTPException:

            db.rollback()
            raise

        except SQLAlchemyError:

            db.rollback()

            raise HTTPException(
                503,
                detail='No se pudo eliminar la fotografía.'
            ) from None

        cls._limpiar(entidad, foto_anterior)

        return {
            'foto_perfil': None,
            'foto': None
        }

    # ============================
    # CONSULTAR FOTOGRAFIA
    # ============================

    @staticmethod
    def consultar(entidad):

        return Fotos.leer(entidad)