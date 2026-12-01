import hashlib
import hmac
import secrets
import time
from cryptography.exceptions import InvalidTag
from fastapi import HTTPException
from config import config
from db.mysql.repositorio import RepositorioIdentidades
from seguridad.sesiones import RepositorioSesiones
from seguridad.cifrado import cifrar_generico, descifrar_generico
from schemas.identidad import AltaPersona, CambioContrasena, RegistroDispositivo
from schemas.peticiones import PeticionSesion
from seguridad.auditoria import Auditoria
from seguridad.confianza import Confianza
from seguridad.protocolo import Protocolo
from .administradores_controller import AdministradoresController
from .contrasenas_controller import ContrasenasController
from .dispositivos_controller import DispositivosController
from .usuarios_controller import UsuariosController


# Con contra_cambiada = 0 (contraseña provisional) la sesión solo puede hacer esto.
ACCIONES_CAMBIO_PENDIENTE = frozenset({'cambiar_contrasena', 'salir', 'perfil', 'sesion_actual'})
# Acciones tras las cuales la sesión se cierra (hay que iniciar sesión de nuevo).
ACCIONES_QUE_CIERRAN = frozenset({'salir', 'cambiar_contrasena'})


class SesionesController:
    @staticmethod
    def cambio_pendiente(entidad):
        # Se lee de SQL en cada petición (como es_maestro): no depende de lo guardado en Redis.
        return entidad.tipo != 'dispositivo' and not entidad.seguridad.contra_cambiada

    def comunicar(self, paquete, db, accion_requerida=None):
        repo = RepositorioSesiones()
        id_sesion = paquete.id_sesion
        r = repo.obtener(id_sesion)
        if r is None:
            raise HTTPException(401, detail='Sesión inválida o vencida.')
        error = HTTPException(401, detail='Petición cifrada inválida.')
        try:
            e = RepositorioIdentidades(db).por_id(r['tipo'], int(r['id_cliente']))
            llave = Confianza.llave(e)
            if e.id_priv != int(r['id_priv']) or not hmac.compare_digest(hashlib.sha256(llave).hexdigest(), r['huella']):
                raise error
            datos = Protocolo.leer_json(descifrar_generico(id_sesion, paquete.pl_c, paquete.iv))
            pl = PeticionSesion.model_validate(datos)
            if (pl.id_sesion != id_sesion or pl.servidor != config.servidor or pl.id_cliente != e.id_pub
                    or pl.tipo != e.tipo or abs(time.time() - pl.emitida) > 60
                    or (accion_requerida and pl.accion != accion_requerida)):
                raise error
        except (ValueError, TypeError, KeyError, InvalidTag):
            raise error from None
        estado = repo.consumir_peticion(id_sesion, pl.peticion_id, r['epoca'])
        if estado <= 0:
            raise HTTPException(409 if estado == 0 else 401,
                                detail='Petición ya utilizada.' if estado == 0 else 'Sesión vencida.')
        try:
            ok, resultado = self.operar(pl, e, db, r)
        except ValueError:
            ok, resultado = False, 'Los datos de la operación no son válidos.'
        respuesta = {'proposito': 'comunicacion', 'direccion': 'respuesta', 'servidor': config.servidor,
                     'id_sesion': id_sesion, 'id_cliente': e.id_pub, 'tipo': e.tipo,
                     'peticion_id': pl.peticion_id, 'ok': ok, 'resultado': resultado}
        iv = secrets.token_bytes(12)
        cifrado = cifrar_generico(id_sesion, Protocolo.json(respuesta), iv)
        if cifrado is None:
            raise HTTPException(401, detail='Sesión inválida o vencida.')
        if pl.accion in ACCIONES_QUE_CIERRAN and (pl.accion == 'salir' or ok):
            repo.cerrar(id_sesion, r)
            Auditoria.registrar('sesion_cerrada', tipo=e.tipo, id_cliente=e.id_pub)
        Auditoria.registrar('operacion', tipo=e.tipo, id_cliente=e.id_pub, accion=pl.accion, ok=ok)
        return {'pl_c': Protocolo.base64(cifrado), 'iv': Protocolo.base64(iv)}

    def operar(self, pl, entidad, db, registro):
        if self.cambio_pendiente(entidad) and pl.accion not in ACCIONES_CAMBIO_PENDIENTE:
            return False, 'Debes cambiar tu contraseña provisional antes de continuar.'
        if pl.accion == 'cambiar_contrasena':
            if entidad.tipo == 'dispositivo':
                return False, 'Operación no autorizada.'
            return ContrasenasController.cambiar(CambioContrasena.model_validate(pl.datos), entidad, db)
        if pl.accion == 'eco':
            return True, pl.datos
        if pl.accion == 'salir':
            return True, {'mensaje': 'Sesión cerrada.'}
        if pl.accion == 'sesion_actual':
            return True, {'tipo': entidad.tipo, 'id_pub': entidad.id_pub, 'expira': int(registro['expira'])}
        if pl.accion == 'perfil' and entidad.tipo != 'dispositivo':
            return True, entidad.publica()

        if entidad.tipo == 'administrador':
            if pl.accion == 'usuarios':
                return True, UsuariosController.listar(db)

            if pl.accion == 'administradores':
                if not RepositorioIdentidades.es_administrador_maestro(db, entidad):
                    return False, 'Solo el administrador maestro puede consultar administradores.'
                return True, AdministradoresController.listar(db)

            if pl.accion == 'registrar_usuario':
                return True, UsuariosController().registrar(
                    AltaPersona.model_validate(pl.datos), db, entidad
                )

            if pl.accion == 'dispositivos':
                return True, DispositivosController().listar(db)
            if pl.accion == 'registrar_dispositivo':
                return True, DispositivosController().registrar(
                    RegistroDispositivo.model_validate(pl.datos), db, entidad
                )
            if pl.accion == 'registrar_administrador':
                if not RepositorioIdentidades.es_administrador_maestro(db, entidad):
                    return False, 'Solo el administrador maestro puede registrar administradores.'
                return True, AdministradoresController().registrar(
                    AltaPersona.model_validate(pl.datos), db, entidad
                )
        return False, 'Operación no autorizada.'
