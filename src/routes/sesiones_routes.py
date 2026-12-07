from fastapi import Request, Response
from controllers.sesiones_controller import sesiones_controller
from db.redis.session_repository import COOKIE_PATH, SESSION_COOKIE
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from controllers.sesiones_controller import SesionesController
from db.sql import obtener_db
# Reutiliza los formatos de paquete del módulo original de cifrado.
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada

# Agrupa las rutas de consulta y cierre de sesiones.
router = APIRouter()
# Agrupa la entrada general de comunicación cifrada.
comunicacion = APIRouter()
# Comparte el controlador que procesa nuestras peticiones de sesión.
controller = SesionesController()


# La entrada general recibe el paquete exterior y devuelve una respuesta cifrada.
@comunicacion.post('/', response_model=RespuestaCifrada)
def procesar_peticion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Delega recuperación, descifrado, validación, acción y respuesta.
    return controller.procesar_peticion(datos, db)


@router.post('/actual', response_model=RespuestaCifrada)
def consultar_sesion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Solo permite consultar la sesión mediante una petición cifrada.
    return controller.procesar_peticion(datos, db, 'sesion_actual')


@router.post('/cerrar', response_model=RespuestaCifrada)
def cerrar_sesion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Solo permite cerrar la sesión mediante una petición cifrada.
    return controller.procesar_peticion(datos, db, 'salir')


# Consultar y cerrar sesión también reciben el paquete cifrado de comunicación.
@router.post('/actual', response_model=RespuestaCifrada)
def integracion_actual(
    datos: PeticionCifrada,
    request: Request,
    db: Session = Depends(obtener_db),
):
    return sesiones_controller.procesar_peticion(
        datos, db, 'sesion_actual', id_cookie=request.cookies.get(SESSION_COOKIE)
    )


@router.post('/cerrar', response_model=RespuestaCifrada)
def integracion_cerrar(
    datos: PeticionCifrada,
    request: Request,
    response: Response,
    db: Session = Depends(obtener_db),
):
    resultado = sesiones_controller.procesar_peticion(
        datos, db, 'salir', id_cookie=request.cookies.get(SESSION_COOKIE)
    )
    # La respuesta ya está cifrada; elimina solo la cookie auxiliar del navegador.
    response.delete_cookie(SESSION_COOKIE, path=COOKIE_PATH)
    return resultado


@comunicacion.post('/', response_model=RespuestaCifrada)
def integracion_comunicacion(
    datos: PeticionCifrada,
    request: Request,
    db: Session = Depends(obtener_db),
):
    return sesiones_controller.procesar_peticion(
        datos, db, id_cookie=request.cookies.get(SESSION_COOKIE)
    )


from routes.integracion_routes import RutasIntegracion
RutasIntegracion.conectar(router)

RutasIntegracion.conectar(comunicacion)
