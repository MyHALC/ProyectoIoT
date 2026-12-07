from cryptography.exceptions import InvalidTag
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from db.mysql.models import Contrasena
from db.mysql.repositorio import RepositorioIdentidades
from seguridad.auditoria import Auditoria
from seguridad.confianza import Confianza, Contrasenas


class ContrasenasController:
    @staticmethod
    def cambiar(contrasena_nueva, db, entidad, *, provisional, contrasena_actual=None):
        """Cambio de contraseña de usuarios y administradores con la sesión ya autenticada por la RoT.

        provisional=True  → primer cambio (contra_cambiada = 0); no pide la actual: la sesión ya la comprobó.
        provisional=False → cambio posterior desde el perfil; exige la contraseña actual.
        El hash y contra_cambiada forman parte del sello: la llave se abre con el estado ANTERIOR, se
        cambian los datos y se vuelve a sellar la misma llave, todo en una sola transacción."""
        if entidad.tipo == 'dispositivo':
            raise HTTPException(403, detail='Los dispositivos no tienen contraseña.')
        credenciales = db.scalar(select(Contrasena).where(
            *RepositorioIdentidades.propietario(Contrasena, entidad.tipo, entidad.id_priv)).with_for_update())
        if provisional and credenciales.contra_cambiada != 0:
            raise HTTPException(409, detail='La contrasena provisional ya fue cambiada.')
        if not provisional:
            if credenciales.contra_cambiada != 1:
                raise HTTPException(409, detail='Primero cambia la contrasena provisional.')
            if not Contrasenas.comprobar(contrasena_actual, credenciales.contrasena):
                raise HTTPException(401, detail='La contrasena actual es incorrecta.')
        if Contrasenas.comprobar(contrasena_nueva, credenciales.contrasena):
            raise HTTPException(400, detail='La contrasena nueva debe ser diferente.')
        try:
            llave = Confianza.llave(entidad)
            credenciales.contrasena = Contrasenas.guardar(contrasena_nueva)
            credenciales.contra_cambiada = 1
            Confianza(db).resellar(entidad, llave)
            db.commit()
        except (SQLAlchemyError, ValueError, InvalidTag):
            db.rollback()
            raise HTTPException(500, detail='No se pudo actualizar la contraseña.') from None
        Auditoria.registrar('contrasena_cambiada', tipo=entidad.tipo, id_cliente=entidad.id_pub)
        return {'mensaje': 'Contrasena actualizada correctamente. Inicia sesion de nuevo.'}
