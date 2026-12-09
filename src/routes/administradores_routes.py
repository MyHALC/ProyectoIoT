from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from controllers.autenticacion_controller import AutenticacionController
from controllers.sesiones_controller import SesionesController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, PeticionLoginCifrada, RespuestaCifrada
from schemas.peticiones import SolicitudReto
from schemas.perfil_usuario_schema import PeticionFotoCifrada

router = APIRouter()
autenticacion = AutenticacionController()


@router.post('/registro/', response_model=RespuestaCifrada)
def registrar(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    # Procesa primero la sesión y el cifrado antes de delegar esta operación.
    return SesionesController().procesar_peticion(datos, db, 'registrar_administrador')


@router.post('/reto/')
def reto(datos: SolicitudReto, db: Session = Depends(obtener_db)):
    return autenticacion.reto(db, 'administrador', datos.id_cliente)


@router.post('/login/', response_model=RespuestaCifrada)
def login(datos: PeticionLoginCifrada, db: Session = Depends(obtener_db)):
    return autenticacion.iniciar(db, 'administrador', datos)


# Operaciones nuevas del ZIP: conservan nuestro canal cifrado y anti-reenvio.
from schemas.cifrado_schema import PeticionCifrada
from controllers.sesiones_controller import SesionesController


@router.post('/listar_administradores', response_model=RespuestaCifrada)
def listar_administradores(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'administradores')


@router.post('/por-correo', response_model=RespuestaCifrada)
def consultar_administrador(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'administrador_por_correo')


@router.post('/perfil', response_model=RespuestaCifrada)
def consultar_perfil(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'perfil_administrador')


@router.patch('/perfil', response_model=RespuestaCifrada)
def actualizar_perfil(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'actualizar_perfil')


@router.patch('/master/administradores/{id_pub}/activo', response_model=RespuestaCifrada)
def cambiar_estado(datos: PeticionCifrada, id_pub: int, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'estado_administrador', id_pub)


@router.post('/cambiar-contrasena', response_model=RespuestaCifrada)
def contrasena_inicial(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'contrasena_inicial')


@router.post('/perfil/contrasena', response_model=RespuestaCifrada)
def cambiar_contrasena(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'cambiar_contrasena')

@router.put('/perfil/foto', response_model=RespuestaCifrada)
def cambiar_foto( datos: PeticionFotoCifrada, db: Session = Depends(obtener_db)):
    return SesionesController(archivo=datos.contenido).procesar_peticion(datos, db,'cambiar_foto_administrador')

@router.delete('/perfil/foto', response_model=RespuestaCifrada)
def borrar_foto(datos: PeticionCifrada, db: Session = Depends(obtener_db)):
    return SesionesController().procesar_peticion(datos, db, 'borrar_foto_administrador')