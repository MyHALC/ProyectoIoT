from cryptography.exceptions import InvalidTag
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from db.mysql.models import Aplicacion, AplicacionInfo, AplicacionRegistrada
from db.mysql.repositorio import RepositorioIdentidades
from schemas.aplicacion_schema import (AplicacionActivoActualizar, AplicacionActivoResponse,
                                       AplicacionActualizarRequest, AplicacionRegistroRequest,
                                       AplicacionResponse)
from seguridad.confianza import Confianza
from .administradores_controller import AdministradoresController
from .registro_controller import RegistroEntidades


class AplicacionesController:
    """Gestión de aplicaciones. Todas las operaciones son del administrador máster."""

    @staticmethod
    def consulta_aplicaciones():
        return (
            select(Aplicacion.id_pub, AplicacionInfo.nombre, AplicacionInfo.tipo_app,
                   AplicacionInfo.origen_cors, Aplicacion.activo, AplicacionRegistrada.fecha_registro)
            .select_from(Aplicacion)
            .join(AplicacionInfo, AplicacionInfo.id_priv == Aplicacion.id_priv)
            .outerjoin(AplicacionRegistrada, AplicacionRegistrada.id_priv_aplicacion == Aplicacion.id_priv)
        )

    def registrar(self, datos, db, responsable):
        # Solo el máster registra aplicaciones. El alta (ids emitidos por la RoT, llave sellada, activación)
        # la hace RegistroEntidades igual que con un dispositivo.
        AdministradoresController.validar_master(responsable, db)
        return RegistroEntidades.aplicacion(datos, db, responsable)

    # Nombre usado por las acciones de sesión.
    registrar_aplicacion = registrar

    def listar_aplicaciones(self, db, responsable, limite=50):
        AdministradoresController.validar_master(responsable, db)
        try:
            filas = db.execute(self.consulta_aplicaciones().order_by(Aplicacion.id_pub).limit(limite)).mappings().all()
            return [AplicacionResponse(**dict(fila)) for fila in filas]
        except SQLAlchemyError as error:
            db.rollback()
            raise HTTPException(503, detail='No se pudieron listar las aplicaciones') from error

    def consultar_aplicacion(self, id_pub, db, responsable):
        AdministradoresController.validar_master(responsable, db)
        try:
            fila = db.execute(self.consulta_aplicaciones().where(Aplicacion.id_pub == id_pub)).mappings().first()
            if fila is None:
                raise HTTPException(404, detail='Aplicación no encontrada')
            return AplicacionResponse(**dict(fila))
        except SQLAlchemyError as error:
            db.rollback()
            raise HTTPException(503, detail='No se pudo consultar la aplicación') from error

    def actualizar_aplicacion(self, id_pub, datos: AplicacionActualizarRequest, db, responsable):
        AdministradoresController.validar_master(responsable, db)
        try:
            aplicacion = db.scalar(select(Aplicacion).where(Aplicacion.id_pub == id_pub))
            if aplicacion is None:
                raise HTTPException(404, detail='Aplicación no encontrada')
            info = db.get(AplicacionInfo, aplicacion.id_priv)
            if info is None:
                raise HTTPException(404, detail='Información de la aplicación no encontrada')

            # Nombre y origen están sellados: la llave se abre con el estado ANTERIOR y se re-sella al final.
            # Una aplicación revocada conserva su llave cifrada: se abre igual, sin exigir que esté activa.
            entidad = RepositorioIdentidades(db).componer('aplicacion', aplicacion)
            llave = Confianza.llave_sellada(entidad)

            if 'nombre' in datos.model_fields_set:
                info.nombre = datos.nombre
            if 'origen_cors' in datos.model_fields_set:
                if datos.origen_cors is not None:
                    existente = db.scalar(select(AplicacionInfo.id_priv).where(
                        AplicacionInfo.origen_cors == datos.origen_cors,
                        AplicacionInfo.id_priv != aplicacion.id_priv).limit(1))
                    if existente is not None:
                        raise HTTPException(409, detail='El origen CORS ya está registrado')
                info.origen_cors = datos.origen_cors
            db.flush()

            # Re-sella la MISMA llave con los datos nuevos (misma transacción).
            if llave is not None:
                Confianza(db).resellar(entidad, llave)

            fila = db.execute(self.consulta_aplicaciones().where(Aplicacion.id_pub == id_pub)).mappings().first()
            if fila is None:
                raise HTTPException(404, detail='No se pudo recuperar la aplicación')
            resultado = AplicacionResponse(**dict(fila))
            db.commit()
            return resultado
        except InvalidTag:
            db.rollback()
            raise HTTPException(401, detail='La identidad de la aplicación no se pudo verificar') from None
        except HTTPException:
            db.rollback()
            raise
        except IntegrityError as error:
            db.rollback()
            raise HTTPException(409, detail='Conflicto con los datos de la aplicación') from error
        except SQLAlchemyError as error:
            db.rollback()
            raise HTTPException(503, detail='No se pudo actualizar la aplicación') from error

    def cambiar_estado_aplicacion(self, id_pub, datos: AplicacionActivoActualizar, db, responsable):
        AdministradoresController.validar_master(responsable, db)
        try:
            aplicacion = db.scalar(select(Aplicacion).where(Aplicacion.id_pub == id_pub))
            if aplicacion is None:
                raise HTTPException(404, detail='Aplicación no encontrada')
            aplicacion.activo = int(datos.activo)
            resultado = AplicacionActivoResponse(id_pub=aplicacion.id_pub, activo=bool(aplicacion.activo))
            db.commit()
        except HTTPException:
            db.rollback()
            raise
        except SQLAlchemyError as error:
            db.rollback()
            raise HTTPException(503, detail='No se pudo actualizar el estado de la aplicación') from error
        if not datos.activo:
            # Cierra las sesiones abiertas de la aplicación desactivada.
            entidad = RepositorioIdentidades(db).por_id('aplicacion', id_pub)
            if entidad is not None:
                Confianza.invalidar(entidad)
        return resultado
