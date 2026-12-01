if __package__ in (None, ''):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import secrets
from dotenv import set_key
from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from pydantic import ValidationError
from config import config
from db.comprobaciones import comprobar_redis, error_mariadb
from db.sql import obtener_engine
from db.mysql.esquema import EsquemaIoT2
from db.mysql.models import Administrador, Contrasena, DispositivoSeguridad
from db.mysql.repositorio import RepositorioIdentidades
from seguridad.cifrado import ProtectorLlaves
from seguridad.confianza import Confianza, Contrasenas
from seguridad.protocolo import Protocolo
from herramientas.comun import Consola


class Despliegue:
    def ejecutar(self, datos=None):
        comprobar_redis()
        engine = obtener_engine()
        nombre_lock = 'despliegue:' + config.bd
        with engine.connect() as conn:
            if conn.scalar(text('SELECT GET_LOCK(:nombre, 10)'), {'nombre': nombre_lock}) != 1:
                raise RuntimeError('Otro despliegue está en curso.')
            conn.commit()
            try:
                EsquemaIoT2(engine).preparar()
                with Session(bind=conn, expire_on_commit=False) as db:
                    if db.scalar(select(Administrador.id_priv).limit(1)) is not None:
                        if not config.maestra:
                            raise ValueError('Hay administradores existentes. Conserva la llave maestra de esta instalación.')
                        ProtectorLlaves(config.maestra)
                        print('Ya existe un administrador. No se creó otra cuenta ni se cambió la llave maestra.')
                        return None
                    datos = Consola.datos_persona() if datos is None else datos
                    if not config.maestra:
                        for tabla in (Contrasena, DispositivoSeguridad):
                            if db.scalar(select(tabla.llave_hmac_cifrada).where(tabla.llave_hmac_cifrada.is_not(None)).limit(1)) is not None:
                                raise ValueError('Hay llaves cifradas. Debes recuperar la maestra de esta instalación.')
                        config.maestra = Protocolo.base64(secrets.token_bytes(32))
                        set_key(str(config.archivo), 'LLAVE_MAESTRA', config.maestra, quote_mode='never')
                    ProtectorLlaves(config.maestra)
                    # La contraseña la escribe quien despliega, por eso no queda como provisional.
                    admin = RepositorioIdentidades(db).crear_persona(
                        'administrador', datos, Contrasenas.guardar(datos.contrasena), contra_cambiada=1, es_master=1)
                    Confianza(db).establecer(admin, despliegue=True)
                    print('Administrador máster creado y vinculado. Identificador público:', admin.id_pub)
                    return admin.id_pub
            finally:
                conn.execute(text('SELECT RELEASE_LOCK(:nombre)'), {'nombre': nombre_lock})
                conn.commit()


if __name__ == '__main__':
    try:
        Despliegue().ejecutar()
    except ValidationError:
        raise SystemExit('Revisa los datos ingresados y la longitud de los campos.') from None
    except OperationalError as error:
        raise SystemExit(f'MariaDB: {error_mariadb(error)}') from None
    except (ValueError, RuntimeError) as error:
        raise SystemExit(str(error)) from None
