from db.redis.session_repository import SESSION_COOKIE
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, PeticionLoginCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto

router = APIRouter()
autenticacion = AutenticacionController()


@router.post('/registro/', response_model=RespuestaCifrada)
def registrar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Procesa primero la sesión y el cifrado antes de delegar esta operación.
    return SesionesController().procesar_peticion(datos, db, 'registrar_dispositivo')


@router.post('/reto/')
def reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'dispositivo', datos.id_cliente)


@router.post('/autenticar/', response_model=RespuestaCifrada)
def login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'dispositivo', datos)


# Una sola consulta cifrada permite filtrar y recorrer las páginas de dispositivos.
@router.post('/consulta/', response_model=RespuestaCifrada)
def consultar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(
        datos, db, 'consultar_dispositivos', tipo_requerido='administrador')


@router.post('/lecturas/', response_model=RespuestaCifrada, status_code=201)
def registrar_lectura(datos: PeticionCifrada, request: Request,
                      db: Session = Depends(obtener_db)):
    # Guarda una medición del dispositivo usando su sesión y el proceso existente.
    return SesionesController().procesar_peticion(
        datos, db, 'registrar_lectura', id_cookie=request.cookies.get(SESSION_COOKIE))

# Las modificaciones conservan el protocolo cifrado y los permisos existentes.
@router.patch('/{id_pub}', response_model=RespuestaCifrada)
def integracion_actualizar(id_pub: int, datos: PeticionCifrada, request: Request,
                          db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(
        datos, db, 'actualizar_dispositivo', id_requerido=id_pub, id_cookie=request.cookies.get(SESSION_COOKIE))


@router.patch('/{id_pub}/activo', response_model=RespuestaCifrada)
def integracion_estado(id_pub: int, datos: PeticionCifrada, request: Request,
                      db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(
        datos, db, 'estado_dispositivo', id_requerido=id_pub, id_cookie=request.cookies.get(SESSION_COOKIE))


# Asignación de un dispositivo ya registrado a un usuario o a un administrador.
# Mismo paquete cifrado; la acción cifrada debe ser la de la ruta y datos.id_pub debe coincidir con {id_pub}.
# Los permisos los aplica AsignacionesController (asignar a administradores: solo el máster).
@router.post('/{id_pub}/asignar', response_model=RespuestaCifrada)
def asignar(id_pub: int, datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(
        datos, db, 'asignar_dispositivo', id_requerido=id_pub,
        id_cookie=request.cookies.get(SESSION_COOKIE), tipo_requerido='administrador')


@router.post('/{id_pub}/asignaciones', response_model=RespuestaCifrada)
def asignaciones(id_pub: int, datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(
        datos, db, 'asignaciones_dispositivo', id_requerido=id_pub,
        id_cookie=request.cookies.get(SESSION_COOKIE), tipo_requerido='administrador')
