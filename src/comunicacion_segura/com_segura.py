'''
Módulo de comunicación segura: puente entre el frontend y la API.
- Caso login (sin sesión): enviar_info_login / consumir_info_login.
  El usuario viene en los datos; se consulta su id_pub en la BD según tipo_cuenta.
- Caso genérico (con sesión): enviar_info_generico / consumir_info_generico.
  El id_sesion viaja en la cookie iot_sid; el body solo lleva {pl_c, iv}.
- En peticiones GET no hay body: solo se descifra la respuesta.
- El AAD del login es el código de la aplicación (id_app): se recibe como argumento y se valida con schema.
- El caso genérico no lleva AAD (ya hay sesión).
'''
import json
import os
import base64
from pydantic import ValidationError
from sqlalchemy import select
from cryptography.exceptions import InvalidTag
from db.mysql.models import Usuario, Administrador
from middleware.cifrado import cifrar_login, descifrar_login, cifrar_generico, descifrar_generico
from schemas.cifrado_schema import PaqueteCifrado
from schemas.com_segura_schema import MensajeJson, CodigoAplicacion

'''
````````````````````Funciones micelaneas````````````````````
'''

def obtener_id_cliente(db, usuario, tipo_cuenta):                       # Busca la cuenta por su nombre y devuelve su id_pub
    if tipo_cuenta == "usuario":
        cuenta = Usuario                                                # Tabla usuarios
    elif tipo_cuenta == "administrador":
        cuenta = Administrador                                          # Tabla administradores
    else:
        raise ValueError("Tipo de cuenta no válido")
    consulta = select(cuenta.id_pub).where(cuenta.usuario == usuario)   # Columna id_pub de la tabla, filtrando por usuario
    return db.scalar(consulta)                                          # Devuelve el id_pub o None si no existe

def preparar_datos(datos):                                              # Valida los datos y los deja listos para cifrar
    try:
        mensaje = MensajeJson(contenido=datos)                          # Nuestro schema: debe ser un objeto JSON {}
    except ValidationError:
        raise ValueError("Los datos no son un objeto JSON {} válido")
    pl = json.dumps(mensaje.contenido, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")                  # Diccionario -> texto JSON -> bytes
    iv = os.urandom(12)                                                 # IV nuevo en cada cifrado
    return pl, iv

def validar_id_app(id_app):                                             # Valida el código de la aplicación con nuestro schema
    try:
        return CodigoAplicacion(id_app=id_app).id_app                   # Texto válido -> bytes listos para usarse como AAD
    except ValidationError:
        raise ValueError("El código de la aplicación (id_app) no es válido")

def armar_body(pl_c, iv):                                               # Convierte el resultado del cifrado en el body JSON
    if pl_c is None:                                                    # El middleware no encontró la llave
        raise ValueError("No se encontró la llave")
    return {
        "pl_c": base64.b64encode(pl_c).decode("ascii"),                 # bytes -> Base64 -> texto
        "iv": base64.b64encode(iv).decode("ascii"),
    }

def abrir_respuesta(respuesta):                                         # Valida la respuesta y convierte pl_c e iv a bytes
    try:
        mensaje = MensajeJson(contenido=respuesta)                      # Nuestro schema: debe ser un objeto JSON {}
        return PaqueteCifrado.model_validate(mensaje.contenido)         # Schema del middleware: Base64 -> bytes
    except ValidationError:
        raise ValueError("La respuesta no tiene el formato {pl_c, iv} esperado")

def leer_datos(pl):                                                     # Convierte lo descifrado en diccionario
    if pl is None:                                                      # El middleware no encontró la llave
        raise ValueError("No se encontró la llave")
    try:
        datos = json.loads(pl)                                          # Bytes descifrados -> objeto de Python
    except ValueError:
        raise ValueError("Lo descifrado no es JSON válido")
    if not isinstance(datos, dict):                                     # Solo aceptamos objetos JSON {}
        raise ValueError("Lo descifrado no es un objeto JSON {}")
    return datos

'''
````````````````````Caso login````````````````````
'''
def enviar_info_login(datos, db, tipo_cuenta, id_app):                  # Cifra los datos del login con la Sub de la cuenta
    aad = validar_id_app(id_app)                                        # El código de la aplicación se recibe, no se crea
    pl, iv = preparar_datos(datos)
    usuario = datos.get("usuario")                                      # El usuario viene en los datos del login
    if usuario is None:
        raise ValueError("El login debe incluir 'usuario'")
    id_cliente = obtener_id_cliente(db, usuario, tipo_cuenta)           # Consulta a la BD: usuario -> id_pub
    if id_cliente is None:
        raise ValueError("Usuario no encontrado")
    pl_c = cifrar_login(db, id_cliente, tipo_cuenta, pl, iv, aad)       # Middleware: cifra con la Sub y el AAD
    body = armar_body(pl_c, iv)
    body["id_cliente"] = id_cliente                                     # El backend necesita el id para buscar la Sub
    body["id_app"] = id_app                                             # El backend necesita el código para usarlo como AAD
    return body

def consumir_info_login(respuesta, id_cliente, db, tipo_cuenta, id_app):  # Descifra la respuesta del login con la Sub
    aad = validar_id_app(id_app)                                        # El mismo código con el que se envió el login
    paquete = abrir_respuesta(respuesta)
    try:
        pl = descifrar_login(db, id_cliente, tipo_cuenta, paquete.pl_c, paquete.iv, aad)  # Middleware: descifra con la Sub y el AAD
    except InvalidTag:
        raise ValueError("El mensaje fue alterado o la llave no corresponde")
    return leer_datos(pl)

'''
````````````````````Caso genérico````````````````````
'''
def enviar_info_generico(datos, id_sesion):                             # Cifra los datos con la llave de sesión
    pl, iv = preparar_datos(datos)
    pl_c = cifrar_generico(id_sesion, pl, iv)                           # Middleware: cifra con la llave de sesión
    return armar_body(pl_c, iv)                                         # El id_sesion va en la cookie, no en el body

def consumir_info_generico(respuesta, id_sesion):                       # Descifra la respuesta con la llave de sesión
    paquete = abrir_respuesta(respuesta)
    try:
        pl = descifrar_generico(id_sesion, paquete.pl_c, paquete.iv)    # Middleware: descifra con la llave de sesión
    except InvalidTag:
        raise ValueError("El mensaje fue alterado o la llave no corresponde")
    return leer_datos(pl)