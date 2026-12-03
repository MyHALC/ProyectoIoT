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
