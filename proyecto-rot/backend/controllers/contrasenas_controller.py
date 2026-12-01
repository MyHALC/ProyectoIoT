from cryptography.exceptions import InvalidTag
from sqlalchemy.exc import SQLAlchemyError
from seguridad.auditoria import Auditoria
from seguridad.confianza import Confianza, Contrasenas


class ContrasenasController:
    @staticmethod
    def cambiar(datos, entidad, db):
        seguridad = entidad.seguridad
        if not Contrasenas.comprobar(datos.contrasena_actual, seguridad.contrasena):
            return False, 'La contraseña actual es incorrecta.'
        if datos.contrasena_nueva == datos.contrasena_actual:
            return False, 'La nueva contraseña debe ser distinta de la actual.'
        try:
            llave = Confianza.llave(entidad)
            seguridad.contrasena = Contrasenas.guardar(datos.contrasena_nueva)
            seguridad.contra_cambiada = 1
            Confianza.resellar(entidad, llave)
            db.commit()
        except (SQLAlchemyError, ValueError, InvalidTag):
            db.rollback()
            return False, 'No se pudo actualizar la contraseña.'
        Auditoria.registrar('contrasena_cambiada', tipo=entidad.tipo, id_cliente=entidad.id_pub)
        return True, {'mensaje': 'Contraseña actualizada correctamente. Inicia sesión de nuevo.'}
