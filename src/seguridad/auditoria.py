from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
from threading import Lock
from time import monotonic

from pymongo.errors import PyMongoError

from db.mongo import eventos_auditoria


class Auditoria:
    lock = Lock()
    logger = logging.getLogger('iot2.auditoria')
    reintento_mongo = 0
    campos_publicos = frozenset({'metodo', 'ruta', 'estado', 'tipo', 'id_cliente', 'accion', 'ok', 'responsable'})

    @classmethod
    def registrar(cls, evento, **campos):
        with cls.lock:
            if not cls.logger.handlers:
                carpeta = Path(os.getenv('IOT_LOG_DIR', str(Path(__file__).resolve().parents[1] / 'logs')))
                carpeta.mkdir(parents=True, exist_ok=True)
                cls.logger.addHandler(RotatingFileHandler(carpeta / 'auditoria.jsonl', maxBytes=5_000_000,
                                                        backupCount=10, encoding='utf-8'))
                cls.logger.setLevel(logging.INFO)
                cls.logger.propagate = False
        fecha = datetime.now(timezone.utc)
        registro = {k: v for k, v in campos.items() if k in cls.campos_publicos}
        registro.update(fecha=fecha, evento=evento)
        cls.logger.info(json.dumps({**registro, 'fecha': fecha.isoformat()}))
        if monotonic() < cls.reintento_mongo:
            return
        try:
            eventos_auditoria().insert_one(registro)
        except (PyMongoError, ValueError):
            with cls.lock:
                if monotonic() >= cls.reintento_mongo:
                    cls.reintento_mongo = monotonic() + 15
                    logging.getLogger(__name__).warning('MongoDB no disponible. La auditoría se conserva en el archivo local.')
