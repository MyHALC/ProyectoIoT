from typing import Annotated
from controllers.administradores_controller import AdministradoresController
from db.redis.session_repository import SESSION_COOKIE
from schemas.dispositivo_schema import DispositivoConsultaID, DispositivoConsultaAdministrador, DispositivoListado, DispositivoResponse
from controllers.dispositivos_controller import DispositivosController
from fastapi import APIRouter, Depends, Query, Request, Response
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


# Operaciones nuevas del ZIP: conservan nuestro canal cifrado y anti-reenvio.
from schemas.cifrado_schema import PeticionCifrada
from controllers.sesiones_controller import SesionesController


@router.post('/por-id', response_model=RespuestaCifrada)
def consultar_dispositivo(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivo_por_id')


@router.post('/por-administrador', response_model=RespuestaCifrada)
def consultar_por_administrador(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'dispositivos_por_admin')


# Consultas del ZIP: se identifica al administrador mediante su sesión vigente.
@router.get('/por-id', response_model=DispositivoResponse)
def obtener_dispositivo(datos: Annotated[DispositivoConsultaID, Query()], request: Request,
                        db: Session = Depends(obtener_db)):
    responsable = AdministradoresController.validar_administrador_activo(request.cookies.get(SESSION_COOKIE), db)
    return DispositivosController.consultar_por_id(datos.model_dump(), db, responsable)


@router.get('/por-administrador', response_model=list[DispositivoResponse])
def obtener_por_administrador(datos: Annotated[DispositivoConsultaAdministrador, Query()], request: Request,
                             db: Session = Depends(obtener_db)):
    responsable = AdministradoresController.validar_administrador_activo(request.cookies.get(SESSION_COOKIE), db)
    return DispositivosController.consultar_por_administrador(datos.model_dump(), db, responsable)


@router.get('/', response_model=list[DispositivoResponse])
def listar_dispositivos(datos: Annotated[DispositivoListado, Query()], request: Request, response: Response,
                        db: Session = Depends(obtener_db)):
    AdministradoresController.validar_administrador_activo(request.cookies.get(SESSION_COOKIE), db)
    dispositivos = DispositivosController().listar(db)
    response.headers['X-Total-Count'] = str(len(dispositivos))
    return dispositivos[:datos.limite]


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
