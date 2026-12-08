from seguridad.cifrado import config
from db.mysql import connection as modulo_sql


def obtener_engine():
    config.verificar_bd()
    return modulo_sql.obtener_engine()


def obtener_sessionmaker():
    config.verificar_bd()
    return modulo_sql.obtener_sessionmaker()


def obtener_db():
    config.verificar_bd()
    yield from modulo_sql.obtener_db()
