import hmac
import time
from cryptography.exceptions import InvalidTag
from fastapi import HTTPException
from config import config
from db.mysql.repositorio import RepositorioIdentidades
from seguridad.autenticacion import AutenticacionPendiente
from .sesiones_controller import SesionesController
from seguridad.cifrado import descifrar_login
from schemas.peticiones import LoginHmac, LoginReto
from seguridad.confianza import Confianza, Contrasenas
from seguridad.protocolo import Protocolo
from seguridad.auditoria import Auditoria


class AutenticacionController:
    @staticmethod
    def configuracion():
        datos = {'metodo': config.modo, 'servidor': config.servidor, 'version': 3}
        if config.modo == 'hmac':
            datos['epoca'] = AutenticacionPendiente.epoca()
        return datos

    def reto(self, db, tipo, id_cliente):
        if config.modo != 'reto':
            raise HTTPException(409, detail='El servidor utiliza HMAC.')
        entidad = RepositorioIdentidades(db).por_id(tipo, id_cliente)
        try:
            Confianza.llave(entidad)
        except (ValueError, InvalidTag):
            raise HTTPException(401, detail='Identidad sin confianza vigente.') from None
        return AutenticacionPendiente.emitir_reto(entidad)

    @staticmethod
    def huella(entidad):
        import hashlib
        return hashlib.sha256(entidad.llave.encode('ascii')).hexdigest()

    def iniciar(self, db, tipo, paquete):
        error = HTTPException(401, detail='Autenticación inválida, vencida o ya utilizada.')
        entidad = RepositorioIdentidades(db).por_id(tipo, paquete.id_cliente)
        try:
            llave = Confianza.llave(entidad)
            datos = Protocolo.leer_json(descifrar_login(db, paquete.id_cliente, paquete.pl_c, paquete.iv, tipo))
            modelo = LoginReto if config.modo == 'reto' else LoginHmac
            pl = modelo.model_validate(datos)
            if pl.servidor != config.servidor or pl.tipo != tipo or pl.id_cliente != paquete.id_cliente:
                raise error
            # Dispositivos y aplicaciones no usan contraseña; solo las aplicaciones mandan código.
            if tipo in ('dispositivo', 'aplicacion') and pl.contrasena is not None:
                raise error
            if (tipo == 'aplicacion') != (pl.codigo_verificacion is not None):
                raise error
            if config.modo == 'reto':
                reto = pl.reto.model_dump()
                if (reto['id_cliente'] != entidad.id_pub or reto['tipo'] != tipo or
                        reto['servidor'] != config.servidor or reto['huella'] != self.huella(entidad)
                        or not AutenticacionPendiente.consumir_reto(reto)):
                    raise error
            else:
                mensaje = {k: v for k, v in datos.items() if k != 'firma'}
                if (abs(time.time() - pl.emitida) > config.hmac_ttl
                        or not hmac.compare_digest(pl.firma, Protocolo.firma(llave, tipo, mensaje))
                        or not AutenticacionPendiente.reservar_hmac(entidad, pl.nonce, pl.epoca)):
                    raise error
        except (ValueError, TypeError, KeyError, InvalidTag):
            raise error from None
        if tipo in ('usuario', 'administrador') and not Contrasenas.comprobar(pl.contrasena, entidad.seguridad.contrasena):
            raise HTTPException(401, detail='Usuario o contraseña incorrectos.')
        # Aplicaciones: la sesión solo se crea si el código pertenece a esa aplicación.
        if tipo == 'aplicacion':
            from verificador_aplicaciones import verificar
            if not verificar(entidad.id_pub, pl.codigo_verificacion):
                Auditoria.registrar('aplicacion_rechazada', tipo=tipo, id_cliente=entidad.id_pub)
                raise HTTPException(401, detail='Código de verificación de la aplicación inválido.')
        return SesionesController().iniciar(entidad, llave)
