from datetime import datetime, timezone

from fastapi import HTTPException

from mongoengine.connection import get_db, ConnectionFailure
from mongoengine.errors import ValidationError, OperationError
from pymongo.errors import PyMongoError

from db.mongodb.connection import (
    MONGO_ALIAS,
    MONGO_COLECCION,
    conectar_mongodb
)

from db.mongodb.models import RegistroIoT

from schemas.registro_iot_schema import (
    RegistroIoTEntrada,
    RegistroIoTConsulta,
    RegistroIoTResponse,
    MongoConexionResponse
)


# ===============================
# CONVERTIR MODELO A RESPUESTA
# ===============================

def convertir_respuesta(
    registro: RegistroIoT
) -> RegistroIoTResponse:

    return RegistroIoTResponse(
        id=str(registro.id),
        id_priv_dispositivo=registro.id_priv_dispositivo,
        fecha_generacion=registro.fecha_generacion,
        fecha_recepcion=registro.fecha_recepcion,
        payload=dict(registro.payload)
    )


# ===============================
# VERIFICAR CONEXIÓN
# ===============================

def verificar_conexion_mongo() -> MongoConexionResponse:

    try:
        cliente = conectar_mongodb()

        cliente.admin.command("ping")

        db = get_db(alias=MONGO_ALIAS)

        colecciones = list(
            db.list_collections(
                filter={"name": MONGO_COLECCION}
            )
        )

    except (PyMongoError, ConnectionFailure) as error:
        raise HTTPException(
            status_code=503,
            detail="No se pudo conectar con MongoDB"
        ) from error

    if not colecciones:
        raise HTTPException(
            status_code=503,
            detail="La colección registros_iot no existe"
        )

    opciones = colecciones[0].get("options", {})
    timeseries = opciones.get("timeseries", {})

    if (
            timeseries.get("timeField") != "fecha_generacion"
            or timeseries.get("metaField") != "id_priv_dispositivo"
    ):
        raise HTTPException(
            status_code=503,
            detail="La colección no tiene la configuración Time Series esperada"
        )

    return MongoConexionResponse(
        estado="conectada",
        base_datos=db.name,
        coleccion=MONGO_COLECCION,
        tipo="timeseries"
    )


# ===============================
# REGISTRAR LECTURA
# ===============================

def registrar_datos_iot(
    datos: RegistroIoTEntrada
) -> RegistroIoTResponse:

    # Comprobar conexión y colección
    verificar_conexion_mongo()

    # Crear el documento ODM
    registro = RegistroIoT(
        id_priv_dispositivo=datos.id_priv_dispositivo,
        fecha_generacion=datos.fecha_generacion,
        fecha_recepcion=datetime.now(timezone.utc),
        payload=datos.payload
    )

    try:
        # Insertar nuevo registro, sin actualizar otros
        registro.save(force_insert=True)

    except ValidationError as error:
        raise HTTPException(
            status_code=422,
            detail="El documento IoT no es válido"
        ) from error

    except (PyMongoError, OperationError) as error:
        raise HTTPException(
            status_code=503,
            detail="No se pudo guardar el registro IoT"
        ) from error

    return convertir_respuesta(registro)


# ===============================
# OBTENER ÚLTIMO REGISTRO
# ===============================

def obtener_ultimo_registro(
    datos: RegistroIoTConsulta
) -> RegistroIoTResponse:

    verificar_conexion_mongo()

    try:
        registro = (
            RegistroIoT.objects(
                id_priv_dispositivo=datos.id_priv_dispositivo
            )
            .order_by("-fecha_recepcion")
            .first()
        )

    except (PyMongoError, OperationError) as error:
        raise HTTPException(
            status_code=503,
            detail="No se pudo consultar MongoDB"
        ) from error

    if registro is None:
        raise HTTPException(
            status_code=404,
            detail="No existen registros para ese dispositivo"
        )

    return convertir_respuesta(registro)

from bson.errors import InvalidDocument
from pymongo.errors import DocumentTooLarge
from pydantic import Field, ValidationError
from db.mysql.models.dispositivo_registrado import DispositivoRegistrado
from db.mysql.repositorio import RepositorioIdentidades
from schemas.peticiones import ModeloEstricto
from seguridad.protocolo import Protocolo

class ConsultaLectura(ModeloEstricto):
    id_cliente: int | None = Field(default=None, ge=1, le=4294967295)

class RegistrosIoTController:
    @staticmethod
    def conexion():
        return verificar_conexion_mongo()

    @staticmethod
    def respuesta(registro, id_cliente):
        return {
            'id': registro.id,
            'id_cliente': id_cliente,
            'fecha_generacion': registro.fecha_generacion.isoformat(timespec='milliseconds'),
            'fecha_recepcion': registro.fecha_recepcion.isoformat(timespec='milliseconds'),
            'payload': registro.payload,
        }

    @classmethod
    def registrar(cls, datos, entidad):
        if entidad.tipo != 'dispositivo':
            raise HTTPException(403, detail='Solo un dispositivo autenticado puede enviar lecturas.')
        if 'id_priv_dispositivo' in datos:
            raise HTTPException(422, detail='El servidor obtiene el dispositivo de la sesión.')
        try:
            lectura = RegistroIoTEntrada.model_validate({**datos, 'id_priv_dispositivo': entidad.id_priv})
        except (ValidationError, OverflowError):
            raise HTTPException(422, detail='La lectura requiere fecha_generacion con zona horaria y un payload no vacío.') from None
        try:
            Protocolo.json(lectura.payload)
        except (ValueError, RecursionError):
            raise HTTPException(422, detail='El payload debe contener valores JSON válidos.') from None
        try:
            registro = registrar_datos_iot(lectura)
        except (InvalidDocument, DocumentTooLarge, OverflowError):
            raise HTTPException(422, detail='El payload de la lectura no se puede guardar.') from None
        return cls.respuesta(registro, entidad.id_pub)

    @staticmethod
    def dispositivo_consultado(datos, entidad, db):
        if entidad.tipo not in ('dispositivo', 'administrador'):
            raise HTTPException(403, detail='Esta cuenta no puede consultar lecturas.')
        try:
            consulta = ConsultaLectura.model_validate(datos)
        except ValidationError:
            raise HTTPException(422, detail='Usa el ID público del dispositivo en id_cliente.') from None
        if entidad.tipo == 'dispositivo':
            if consulta.id_cliente not in (None, entidad.id_pub):
                raise HTTPException(403, detail='El dispositivo solo puede consultar sus propias lecturas.')
            return entidad
        if consulta.id_cliente is None:
            raise HTTPException(422, detail='Indica el ID público del dispositivo en id_cliente.')
        dispositivo = RepositorioIdentidades(db).por_id('dispositivo', consulta.id_cliente)
        if dispositivo is None or db.get(DispositivoRegistrado, (entidad.id_priv, dispositivo.id_priv)) is None:
            raise HTTPException(404, detail='Dispositivo no encontrado.')
        return dispositivo

    @classmethod
    def ultima(cls, datos, entidad, db):
        dispositivo = cls.dispositivo_consultado(datos, entidad, db)
        registro = obtener_ultimo_registro(RegistroIoTConsulta(id_priv_dispositivo=dispositivo.id_priv))
        return cls.respuesta(registro, dispositivo.id_pub)
