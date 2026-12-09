"""Sello de datos: resumen de los datos de alta de una entidad.

El resumen entra en el contexto autenticado (AAD) con el que la llave de identidad se cifra con
LLAVE_MAESTRA (ver seguridad.cifrado.contexto_identidad). Se recalcula con los datos que hay AHORA en
MariaDB cada vez que se abre la llave: si alguien cambió un dato sellado directo en la base, el resumen
cambia, AES-GCM no valida y la entidad pierde la confianza.

Datos sellados por entidad:
  usuario / administrador : usuario, correo, nombre, apellido, hash de la contraseña, contra_cambiada
                            (administrador además es_master)
  dispositivo             : nombre, tipo_disp, administrador que lo registró
  aplicacion              : nombre, tipo_app, origen_cors, administrador que la registró
No se sellan: activo (cambia al revocar/activar) ni fecha_registro.
"""
import hashlib
import json

VERSION = 'v2'


def datos_sellados(entidad):
    """Lista canónica (orden fijo) de los datos que quedan sellados."""
    f, i, s = entidad.fila, entidad.info, entidad.seguridad
    if entidad.tipo == 'dispositivo':
        campos = [i.nombre, i.tipo_disp, entidad.registrado_por]
    elif entidad.tipo == 'aplicacion':
        campos = [i.nombre, i.tipo_app, i.origen_cors, entidad.registrado_por]
    else:
        campos = [f.usuario, entidad.correo, i.nombre, i.apellido, s.contrasena, int(s.contra_cambiada)]
        if entidad.tipo == 'administrador':
            campos.append(int(f.es_master))
    lista = [VERSION, entidad.tipo, int(f.id_priv), int(f.id_pub), *campos]
    return json.dumps(lista, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def resumen(entidad):
    return hashlib.sha256(datos_sellados(entidad)).hexdigest()
