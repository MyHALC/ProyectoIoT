from bson.errors import InvalidDocument
from fastapi import HTTPException
from pydantic import Field, ValidationError
from pymongo.errors import DocumentTooLarge

from db.mongodb import registros as modulo_registros
from db.mysql.models.dispositivo_registrado import DispositivoRegistrado
from db.mysql.repositorio import RepositorioIdentidades
from schemas.peticiones import ModeloEstricto
from schemas.registro_iot_schema import RegistroIoTConsulta, RegistroIoTEntrada
from seguridad.protocolo import Protocolo


class ConsultaLectura(ModeloEstricto):
    id_cliente: int | None = Field(default=None, ge=1, le=4294967295)


class RegistrosIoTController:
    @staticmethod
    def conexion():
        return modulo_registros.verificar_conexion_mongo()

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
            registro = modulo_registros.registrar_datos_iot(lectura)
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
        # Registrado por este administrador o asignado a él (permisos_dispositivos).
        from .permisos_dispositivos import administra
        if dispositivo is None or not administra(db, entidad, dispositivo.id_priv):
            raise HTTPException(404, detail='Dispositivo no encontrado.')
        return dispositivo

    @classmethod
    def ultima(cls, datos, entidad, db):
        dispositivo = cls.dispositivo_consultado(datos, entidad, db)
        registro = modulo_registros.obtener_ultimo_registro(RegistroIoTConsulta(id_priv_dispositivo=dispositivo.id_priv))
        return cls.respuesta(registro, dispositivo.id_pub)