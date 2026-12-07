from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from controllers.autenticacion_controller import AutenticacionController
from controllers.usuarios_controller import UsuariosController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionLoginCifrada, RespuestaCifrada
from schemas.identidad import RegistroPersona
from schemas.peticiones import SolicitudReto

router = APIRouter()
autenticacion = AutenticacionController()
usuarios = UsuariosController()


@router.post('/registro/', status_code=201)
def registrar(datos: RegistroPersona, db: Session = Depends(obtener_db)):
    return usuarios.registrar(datos, db)


@router.post('/reto/')
def reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'usuario', datos.id_cliente)


@router.post('/login/', response_model=RespuestaCifrada)
def login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'usuario', datos)


# Operaciones nuevas del ZIP: conservan nuestro canal cifrado y anti-reenvio.
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada
from controllers.sesiones_controller import SesionesController


@router.post('/por-correo', response_model=RespuestaCifrada)
def consultar_usuario(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'usuario_por_correo')


# Adaptadores: las rutas delegan en los controladores y métodos del ZIP.
from fastapi import Request, Response
from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from schemas.cifrado_schema import PeticionLoginCifrada, PeticionLoginFrontend, PeticionCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto
from db.mysql.connection import obtener_db

@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return AutenticacionController().reto(db, 'usuario', datos.id_cliente)

@router.post('/login/', response_model=RespuestaCifrada)
def integracion_login(datos: PeticionLoginFrontend, response: Response, db: Session = Depends(obtener_db)):
    return AutenticacionController().iniciar(db, 'usuario', datos, response)

@router.post('/por-correo', response_model=RespuestaCifrada)
def integracion_por_correo(datos: PeticionCifrada, request: Request, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'usuario_por_correo', id_cookie=request.cookies.get('iot_sid'))


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)
