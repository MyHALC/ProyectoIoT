"""Subida de la foto de perfil.

El canal cifrado limita cada paquete a 4096 bytes, así que la imagen viaja en el cuerpo
de la petición (binario) y la autorización en el encabezado X-Peticion: un paquete
cifrado normal con la acción 'subir_foto' cuyo contenido incluye el SHA-256 de la imagen.
El backend descifra el paquete con la llave de la sesión, comprueba contador y vigencia,
y solo guarda la imagen si su hash coincide con el firmado.
"""
import json
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError
from sqlalchemy.orm import Session
from controllers.sesiones_controller import SesionesController
from db.sql import obtener_db
from schemas.cifrado_schema import PeticionCifrada, RespuestaCifrada
from servicios.fotos import MAX_FOTO

router = APIRouter()


@router.post('/foto', response_model=RespuestaCifrada)
async def subir_foto(request: Request, x_peticion: str = Header(..., max_length=8192),
                     db: Session = Depends(obtener_db)):
    try:
        paquete = PeticionCifrada.model_validate(json.loads(x_peticion))
    except (ValueError, ValidationError):
        raise HTTPException(422, detail='El formato de la petición no es válido.') from None
    declarado = request.headers.get('content-length')
    if declarado and declarado.isdigit() and int(declarado) > MAX_FOTO:
        raise HTTPException(413, detail='La imagen no debe pasar de 2 MB.')
    contenido = bytearray()
    async for parte in request.stream():
        contenido.extend(parte)
        if len(contenido) > MAX_FOTO:
            raise HTTPException(413, detail='La imagen no debe pasar de 2 MB.')
    controlador = SesionesController(archivo=bytes(contenido))
    return await run_in_threadpool(controlador.procesar_peticion, paquete, db, 'subir_foto')
