from datetime import datetime, timezone
from math import fsum, isfinite
from fastapi import HTTPException
from pydantic import ValidationError
from mongoengine.connection import ConnectionFailure
from mongoengine.errors import OperationError
from pymongo.errors import PyMongoError
from db.mongodb import registros as modulo_registros
from db.mysql.repositorio import RepositorioIdentidades
from schemas.medicion_schema import ConsultaHistorial, ConsultaResumen, ConsultaAlertas, ConsultaConsumo
from .registros_iot_controller import RegistrosIoTController
from .consumo_disp_controller import ConsumoDispController


class MedicionesController:
    @staticmethod
    def _leer(datos, entidad, db, modelo):
        # Reutiliza permisos y consultas de los controladores ya existentes.
        try:
            consulta = modelo.model_validate(datos)
        except ValidationError:
            raise HTTPException(422, detail='Revisa las fechas, límites y parámetros de la consulta.') from None
        if entidad.tipo == 'usuario':
            if consulta.id_cliente is None:
                raise HTTPException(422, detail='Indica el ID público del dispositivo en id_cliente.')
            ConsumoDispController._obtener_dispositivos_autorizados(
                entidad.tipo, entidad.id_pub, consulta.id_cliente, db)
            dispositivo = RepositorioIdentidades(db).por_id('dispositivo', consulta.id_cliente)
            if dispositivo is None:
                raise HTTPException(404, detail='Dispositivo no encontrado.')
        else:
            dispositivo = RegistrosIoTController.dispositivo_consultado(
                {'id_cliente': consulta.id_cliente}, entidad, db)
        desde = consulta.desde or datetime(1970, 1, 1, tzinfo=timezone.utc)
        hasta = consulta.hasta or datetime.now(timezone.utc)
        if desde >= hasta:
            raise HTTPException(422, detail='El período de consulta no es válido.')
        try:
            modulo_registros.verificar_conexion_mongo()
            registros = list(ConsumoDispController._leer_historial_dispositivo(
                dispositivo.id_priv, desde, hasta, consulta.limite + 1,
                getattr(consulta, 'desplazamiento', 0)))
        except (PyMongoError, OperationError, ConnectionFailure):
            raise HTTPException(503, detail='No se pudieron consultar las mediciones de MongoDB.') from None
        return consulta, dispositivo, registros[:consulta.limite], len(registros) > consulta.limite

    @staticmethod
    def _valores(registros, campo):
        # Ignora campos ausentes, texto y booleanos; devuelve solo números finitos.
        # Busca primero coincidencia exacta y, si no existe, sin distinguir mayúsculas/minúsculas.
        campo_limpio = campo.strip()
        campo_norm = campo_limpio.casefold()
        resultado = []
        for r in registros:
            payload = r.payload if isinstance(r.payload, dict) else {}
            if campo_limpio in payload:
                valor = payload[campo_limpio]
            else:
                valor = next(
                    (v for k, v in payload.items() if isinstance(k, str) and k.strip().casefold() == campo_norm),
                    None,
                )
            if isinstance(valor, (int, float)) and not isinstance(valor, bool) and isfinite(valor):
                resultado.append((r, valor))
        return resultado

    @staticmethod
    def _exigir_periodo_completo(hay_mas):
        if hay_mas:
            raise HTTPException(422, detail='El período supera el límite de lecturas. Reduce el rango o aumenta limite hasta 1000.')

    @classmethod
    def historial(cls, datos, entidad, db):
        # Consulta registros por fecha; no modifica ni elimina mediciones.
        consulta, dispositivo, registros, hay_mas = cls._leer(datos, entidad, db, ConsultaHistorial)
        return {'id_cliente': dispositivo.id_pub, 'total': len(registros),
                'desplazamiento': consulta.desplazamiento, 'hay_mas': hay_mas,
                'datos': [RegistrosIoTController.respuesta(r, dispositivo.id_pub) for r in registros]}

    @classmethod
    def resumen(cls, datos, entidad, db):
        # Calcula mínimo, máximo, promedio y último valor del campo solicitado.
        consulta, dispositivo, registros, hay_mas = cls._leer(datos, entidad, db, ConsultaResumen)
        cls._exigir_periodo_completo(hay_mas)
        valores = [v for _, v in cls._valores(registros, consulta.campo)]
        return {'id_cliente': dispositivo.id_pub, 'campo': consulta.campo,
                'total_lecturas': len(registros), 'valores_validos': len(valores),
                'lecturas_sin_valor_numerico': len(registros) - len(valores),
                'minimo': min(valores) if valores else None, 'maximo': max(valores) if valores else None,
                'promedio': fsum(valores) / len(valores) if valores else None,
                'ultimo': valores[-1] if valores else None}

    @classmethod
    def alertas(cls, datos, entidad, db):
        # Detecta valores fuera de los límites recibidos; no guarda nuevas alertas.
        consulta, dispositivo, registros, hay_mas = cls._leer(datos, entidad, db, ConsultaAlertas)
        cls._exigir_periodo_completo(hay_mas)
        alertas = []
        for registro, valor in cls._valores(registros, consulta.campo):
            tipo = None
            if consulta.minimo is not None and valor < consulta.minimo:
                tipo = 'bajo_minimo'
            elif consulta.maximo is not None and valor > consulta.maximo:
                tipo = 'sobre_maximo'
            if tipo:
                alertas.append({'id': registro.id, 'fecha_generacion': registro.fecha_generacion.isoformat(),
                                'valor': valor, 'tipo': tipo})
        return {'id_cliente': dispositivo.id_pub, 'campo': consulta.campo,
                'minimo': consulta.minimo, 'maximo': consulta.maximo,
                'total_alertas': len(alertas), 'datos': alertas}

    @classmethod
    def consumo(cls, datos, entidad, db):
        # El campo debe contener energía en kWh, no potencia en W.
        consulta, dispositivo, registros, hay_mas = cls._leer(datos, entidad, db, ConsultaConsumo)
        cls._exigir_periodo_completo(hay_mas)
        valores = [v for _, v in cls._valores(registros, consulta.campo)]
        if any(v < 0 for v in valores):
            raise HTTPException(422, detail='Las lecturas de consumo deben ser energías no negativas en kWh.')
        if consulta.modo == 'contador':
            if len(valores) < 2:
                raise HTTPException(422, detail='El modo contador requiere al menos dos lecturas.')
            if any(b < a for a, b in zip(valores, valores[1:])):
                raise HTTPException(422, detail='El contador disminuyó o se reinició; consulta un período sin reinicios.')
            consumo = valores[-1] - valores[0]
        else:
            consumo = fsum(valores)
        return {'id_cliente': dispositivo.id_pub, 'campo': consulta.campo, 'modo': consulta.modo,
                'total_lecturas': len(registros), 'valores_validos': len(valores),
                'lecturas_sin_valor_numerico': len(registros) - len(valores),
                'consumo_kwh': consumo, 'factor': consulta.factor,
                'valor_calculado': consumo * consulta.factor if consulta.factor is not None else None}
