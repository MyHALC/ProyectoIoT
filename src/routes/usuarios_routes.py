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


# Operaciones nuevas: conservan nuestro canal cifrado y anti-reenvio.
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada
from controllers.sesiones_controller import SesionesController


@router.post('/por-correo', response_model=RespuestaCifrada)
def consultar_usuario(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'usuario_por_correo')


# Endpoints de perfil y monitoreo; reutilizan el canal cifrado actual.
sesiones_controller = SesionesController()


@router.post('/perfil/', response_model=RespuestaCifrada)
def consultar_perfil(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'perfil_usuario', tipo_requerido='usuario'
    )


@router.patch('/perfil/', response_model=RespuestaCifrada)
def actualizar_perfil(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'actualizar_perfil_usuario', tipo_requerido='usuario'
    )


@router.post('/perfil/contrasena/', response_model=RespuestaCifrada)
def cambiar_contrasena(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'contrasena_usuario', tipo_requerido='usuario'
    )


@router.post('/perfil/sesion/', response_model=RespuestaCifrada)
def consultar_sesion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'sesion_usuario', tipo_requerido='usuario'
    )


@router.post('/perfil/sesion/cerrar/', response_model=RespuestaCifrada)
def cerrar_sesion(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'cerrar_sesion_usuario', tipo_requerido='usuario'
    )


@router.post('/dispositivos/monitoreo/', response_model=RespuestaCifrada)
def monitorear_dispositivos(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return sesiones_controller.procesar_peticion(
        datos, db, 'monitorear_dispositivos_usuario', tipo_requerido='usuario'
    )
