from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import HTTPException
from mongoengine.connection import ConnectionFailure
from mongoengine.errors import OperationError
from pydantic import ValidationError
from pymongo.errors import PyMongoError
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from db.mongodb import registros as modulo_mongo
from db.mongodb.models import RegistroIoT
from db.mysql.models import Administrador, Dispositivo, DispositivoInfo, Usuario
try:
    from db.mysql.models import UsuarioDispositivo
except ImportError:
    from db.mysql.usuario_dispositivo import UsuarioDispositivo
from db.redis.session_repository import obtener_sesion
from schemas.consumo_disp_schema import (
    ConsumoDispConsulta,
    ConsumoDispResponse,
    LecturaDispositivoResponse,
)
from schemas.registro_iot_schema import RegistroIoTConsulta


FECHA_MINIMA = datetime(1970, 1, 1, tzinfo=timezone.utc)


class ConsumoDispController:
    @staticmethod
    def _validar_sesion_redis(session_id: str | None) -> tuple[str, int]:
        if not session_id:
            raise HTTPException(status_code=401, detail="No existe una sesión activa.")
        try:
            sesion = obtener_sesion(session_id)
        except RedisError as error:
            raise HTTPException(status_code=503, detail="Redis no está disponible.") from error
        if sesion is None:
            raise HTTPException(status_code=401, detail="Sesión inválida o expirada.")
        return sesion["tipo_cuenta"], sesion["id_pub"]

    @staticmethod
    def _obtener_dispositivos_autorizados(
        tipo_cuenta: str,
        id_pub_cuenta: int,
        id_pub_dispositivo: int | None,
        db: Session,
    ) -> tuple[Literal["administrador", "usuario"], dict[int, dict[str, Any]]]:
        modelos_cuenta = {"administrador": Administrador, "usuario": Usuario}
        modelo_cuenta = modelos_cuenta.get(tipo_cuenta)
        if modelo_cuenta is None:
            raise HTTPException(status_code=403, detail="Tipo de cuenta no autorizado.")

        try:
            id_priv_cuenta = db.scalar(
                select(modelo_cuenta.id_priv).where(
                    modelo_cuenta.id_pub == id_pub_cuenta,
                    modelo_cuenta.activo == 1,
                )
            )
            if id_priv_cuenta is None:
                raise HTTPException(
                    status_code=403,
                    detail="La cuenta no existe o está desactivada.",
                )

            consulta = select(
                Dispositivo.id_priv,
                Dispositivo.id_pub,
                Dispositivo.activo,
                DispositivoInfo.nombre,
                DispositivoInfo.tipo_disp,
            ).join(DispositivoInfo, DispositivoInfo.id_priv == Dispositivo.id_priv)

            if tipo_cuenta == "usuario":
                consulta = consulta.join(
                    UsuarioDispositivo,
                    UsuarioDispositivo.id_priv_dispositivo == Dispositivo.id_priv,
                ).where(
                    UsuarioDispositivo.id_priv_usuario == id_priv_cuenta,
                    UsuarioDispositivo.activo == 1,
                )

            if id_pub_dispositivo is not None:
                consulta = consulta.where(Dispositivo.id_pub == id_pub_dispositivo)

            filas = db.execute(consulta).all()

            if id_pub_dispositivo is not None and not filas:
                if tipo_cuenta == "usuario":
                    existe = db.scalar(
                        select(Dispositivo.id_priv).where(
                            Dispositivo.id_pub == id_pub_dispositivo
                        )
                    )
                    if existe is not None:
                        raise HTTPException(
                            status_code=403,
                            detail="No tienes permiso para consultar este dispositivo.",
                        )
                raise HTTPException(
                    status_code=404,
                    detail="El dispositivo solicitado no existe.",
                )
        except SQLAlchemyError as error:
            raise HTTPException(
                status_code=503,
                detail="No se pudo consultar MariaDB.",
            ) from error

        dispositivos = {
            fila.id_priv: {
                "id_pub_dispositivo": fila.id_pub,
                "nombre": fila.nombre,
                "tipo_disp": fila.tipo_disp,
                "activo": bool(fila.activo),
            }
            for fila in filas
        }
        return tipo_cuenta, dispositivos

    @staticmethod
    def _leer_historial_dispositivo(
        id_priv: int,
        desde: datetime,
        hasta: datetime,
        limite: int,
        desplazamiento: int,
    ):
        repositorio = getattr(modulo_mongo, "RepositorioRegistrosIoT", None)
        if repositorio is not None:
            return repositorio.historial(id_priv, desde, hasta, limite, desplazamiento)

        consulta = (
            RegistroIoT.objects(
                id_priv_dispositivo=id_priv,
                fecha_generacion__gte=desde,
                fecha_generacion__lt=hasta,
            )
            .order_by("fecha_generacion", "id")
            .skip(desplazamiento)
            .limit(limite)
        )
        return [modulo_mongo.convertir_respuesta(registro) for registro in consulta]

    def _consumir_por_cuenta(
        self,
        tipo_cuenta: str,
        id_pub_cuenta: int,
        datos: ConsumoDispConsulta,
        db: Session,
    ) -> ConsumoDispResponse:
        rol, mapa_dispositivos = self._obtener_dispositivos_autorizados(
            tipo_cuenta,
            id_pub_cuenta,
            datos.id_pub_dispositivo,
            db,
        )
        if not mapa_dispositivos:
            return ConsumoDispResponse(rol=rol, total=0, datos=[])

        ids_priv = list(mapa_dispositivos)
        try:
            if datos.solo_ultimo:
                registros = []
                for id_priv in ids_priv:
                    try:
                        registros.append(
                            modulo_mongo.obtener_ultimo_registro(
                                RegistroIoTConsulta(id_priv_dispositivo=id_priv)
                            )
                        )
                    except HTTPException as error:
                        if error.status_code != 404:
                            raise
                registros.sort(key=lambda registro: registro.fecha_recepcion, reverse=True)
                registros = registros[datos.desplazamiento : datos.desplazamiento + datos.limite]
            else:
                modulo_mongo.verificar_conexion_mongo()
                desde = datos.desde or FECHA_MINIMA
                hasta = datos.hasta or datetime.now(timezone.utc)
                if desde >= hasta:
                    registros = []
                elif len(ids_priv) == 1:
                    registros = self._leer_historial_dispositivo(
                        ids_priv[0], desde, hasta, datos.limite, datos.desplazamiento
                    )
                else:
                    tope = datos.desplazamiento + datos.limite
                    registros = [
                        registro
                        for id_priv in ids_priv
                        for registro in self._leer_historial_dispositivo(
                            id_priv, desde, hasta, tope, 0
                        )
                    ]
                    registros.sort(key=lambda registro: (registro.fecha_generacion, registro.id))
                    registros = registros[datos.desplazamiento : tope]
        except (PyMongoError, OperationError, ConnectionFailure) as error:
            raise HTTPException(
                status_code=503,
                detail="No se pudo consultar MongoDB.",
            ) from error

        lecturas = [
            LecturaDispositivoResponse(
                id_registro=registro.id,
                **mapa_dispositivos[registro.id_priv_dispositivo],
                fecha_generacion=registro.fecha_generacion,
                fecha_recepcion=registro.fecha_recepcion,
                payload=registro.payload,
            )
            for registro in registros
        ]
        return ConsumoDispResponse(rol=rol, total=len(lecturas), datos=lecturas)

    def consumir_info_dispositivos(
        self,
        datos: ConsumoDispConsulta,
        session_id: str | None,
        db: Session,
    ) -> ConsumoDispResponse:
        tipo_cuenta, id_pub_cuenta = self._validar_sesion_redis(session_id)
        return self._consumir_por_cuenta(tipo_cuenta, id_pub_cuenta, datos, db)

    def consumir_desde_entidad(
        self,
        datos: dict[str, Any],
        entidad: Any,
        db: Session,
    ) -> dict[str, Any]:
        try:
            consulta = ConsumoDispConsulta.model_validate(datos or {})
        except ValidationError as error:
            raise HTTPException(
                status_code=422,
                detail="Los parámetros de consulta no son válidos.",
            ) from error
        respuesta = self._consumir_por_cuenta(entidad.tipo, entidad.id_pub, consulta, db)
        return respuesta.model_dump(mode="json")


consumo_disp_controller = ConsumoDispController()
