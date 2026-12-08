"""Rutas de aplicaciones: alta por el máster y login de la aplicación.

  POST /api/aplicaciones/registro/  paquete cifrado con la sesión del máster (acción registrar_aplicacion)
  POST /api/aplicaciones/reto/      reto del login (modo reto)
  POST /api/aplicaciones/login/     login cifrado con la llave de la aplicación; trae codigo_verificacion
                                     y crea una sesión de 4 horas solo si verificador_aplicaciones.verificar lo acepta
"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, PeticionLoginCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto

router = APIRouter()
autenticacion = AutenticacionController()


@router.post('/registro/', response_model=RespuestaCifrada)
def integracion_registrar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'registrar_aplicacion')


@router.post('/reto/')
def integracion_reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'aplicacion', datos.id_cliente)


@router.post('/login/', response_model=RespuestaCifrada)
def integracion_login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'aplicacion', datos)
