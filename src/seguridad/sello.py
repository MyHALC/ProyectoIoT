
import hashlib
import json

VERSION = 'v2'


def datos_sellados(entidad):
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
