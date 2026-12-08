"""Protocolo común: cambia el requisito de la entidad, no el flujo criptográfico."""
import hmac
import time
from cryptography.exceptions import InvalidTag
from fastapi import HTTPException
from seguridad.cifrado import config, descifrar_login
from db.mysql.repositorio import RepositorioIdentidades
from seguridad.autenticacion import AutenticacionPendiente
from seguridad.confianza import Confianza, Contrasenas
from seguridad.protocolo import Protocolo
from seguridad.verificador_aplicaciones import verificador_aplicaciones
from schemas.peticiones import LoginHmac, LoginReto
from .sesiones_controller import SesionesController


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

    @staticmethod
    def aplicacion_origen(db, tipo, paquete):
        # El ID de aplicación es público. El código externo es otro dato y va cifrado.
        if tipo == 'dispositivo':
            return None
        valor = getattr(paquete, 'id_app', None)
        valor = valor.decode('ascii') if isinstance(valor, bytes) else valor
        if not isinstance(valor, str) or not valor.isascii() or not valor.isdecimal():
            raise ValueError('id_app debe ser el ID público de una aplicación registrada.')
        if str(int(valor)) != valor:
            raise ValueError('ID de aplicación no canónico.')
        aplicacion = RepositorioIdentidades(db).por_id('aplicacion', int(valor))
        Confianza.llave(aplicacion)
        if tipo == 'aplicacion' and int(valor) != paquete.id_cliente:
            raise ValueError('La aplicación no corresponde al login.')
        if tipo in ('usuario', 'administrador'):
            esperado = 'users' if tipo == 'usuario' else 'admin'
            if aplicacion.info.tipo_app != esperado:
                raise ValueError('La aplicación no corresponde al tipo de persona.')
        return valor.encode('ascii')

    @staticmethod
    def comprobar_requisito(entidad, datos):
        # Solo las personas tienen contraseña y solo las aplicaciones presentan código.
        if entidad.tipo in ('usuario', 'administrador'):
            if datos.codigo_verificacion is not None or not Contrasenas.comprobar(
                    datos.contrasena, entidad.seguridad.contrasena):
                raise HTTPException(401, detail='Usuario o contraseña incorrectos.')
        elif entidad.tipo == 'dispositivo':
            if datos.contrasena is not None or datos.codigo_verificacion is not None:
                raise HTTPException(401, detail='El dispositivo se autentica con ID y llave.')
        else:
            if datos.contrasena is not None or not datos.codigo_verificacion:
                raise HTTPException(401, detail='La aplicación requiere su código externo.')
            verificador_aplicaciones.verificar(entidad.id_pub, datos.codigo_verificacion)

    def iniciar(self, db, tipo, paquete, response=None):
        error = HTTPException(401, detail='Autenticación inválida, vencida o ya utilizada.')
        entidad = RepositorioIdentidades(db).por_id(tipo, paquete.id_cliente)
        try:
            llave = Confianza.llave(entidad)
            aad = self.aplicacion_origen(db, tipo, paquete)
            datos = Protocolo.leer_json(descifrar_login(
                db, paquete.id_cliente, paquete.pl_c, paquete.iv, tipo, aad))
            modelo = LoginReto if config.modo == 'reto' else LoginHmac
            login = modelo.model_validate(datos)
            id_app = aad.decode('ascii') if aad is not None else None
            if (login.servidor != config.servidor or login.tipo != tipo
                    or login.id_cliente != paquete.id_cliente or login.id_app != id_app):
                raise error
            if config.modo == 'reto':
                reto = login.reto.model_dump()
                if (reto['id_cliente'] != entidad.id_pub or reto['tipo'] != tipo
                        or reto['servidor'] != config.servidor or reto['huella'] != self.huella(entidad)
                        or not AutenticacionPendiente.consumir_reto(reto)):
                    raise error
            else:
                mensaje = {k: v for k, v in datos.items() if k != 'firma'}
                if (abs(time.time() - login.emitida) > config.hmac_ttl
                        or not hmac.compare_digest(login.firma, Protocolo.firma(llave, tipo, mensaje))
                        or not AutenticacionPendiente.reservar_hmac(entidad, login.nonce, login.epoca)):
                    raise error
        except (ValueError, TypeError, KeyError, InvalidTag):
            raise error from None
        self.comprobar_requisito(entidad, login)
        return SesionesController.iniciar(entidad, llave, aad=aad, response=response)
