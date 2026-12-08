import hashlib
import secrets
import time
from fastapi import HTTPException
from seguridad.cifrado import config


class AutenticacionPendiente:
    """Retos y marcas HMAC: se usan antes de crear una sesión."""

    @staticmethod
    def _repositorio():
        # Contrato acordado con el equipo de Redis e incorporado desde su ZIP.
        try:
            from db.redis.auth_repository import RepositorioAutenticacion
        except ModuleNotFoundError as error:
            if error.name != 'db.redis.auth_repository':
                raise
            raise HTTPException(
                503, detail='Falta integrar el módulo Redis de autenticación.',
            ) from None
        return RepositorioAutenticacion(prefijo=config.prefijo)

    @staticmethod
    def epoca():
        return AutenticacionPendiente._repositorio().epoca()

    @staticmethod
    def emitir_reto(entidad):
        repositorio = AutenticacionPendiente._repositorio()
        reto = {
            'reto_id': secrets.token_hex(24),
            'nonce': secrets.token_hex(32),
            'id_cliente': entidad.id_pub,
            'tipo': entidad.tipo,
            'servidor': config.servidor,
            'epoca': repositorio.epoca(),
            'huella': hashlib.sha256(entidad.llave.encode('ascii')).hexdigest(),
            'expira': int(time.time()) + config.reto_ttl,
        }
        repositorio.guardar_reto(reto, ttl=config.reto_ttl)
        return reto

    @staticmethod
    def consumir_reto(reto):
        return AutenticacionPendiente._repositorio().consumir_reto(reto)

    @staticmethod
    def reservar_hmac(entidad, nonce, epoca):
        return AutenticacionPendiente._repositorio().reservar_hmac(
            entidad.tipo, entidad.id_priv, nonce, epoca,
            ventana=config.hmac_ttl,
        )
