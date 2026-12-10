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
        """Actualiza credenciales y vuelve a sellar la llave de identidad.

        El primer cambio usa la sesión autenticada como prueba de la contraseña provisional.
        Los cambios posteriores exigen la contraseña actual.
        """
        if entidad.tipo not in ("usuario", "administrador"):
            raise HTTPException(403, detail="Esta identidad no tiene contraseña.")

        credenciales = db.scalar(
            select(Contrasena)
            .where(*RepositorioIdentidades.propietario(Contrasena, entidad.tipo, entidad.id_priv))
            .with_for_update()
        )
        if credenciales is None:
            raise HTTPException(404, detail="No se encontraron las credenciales de la identidad.")

        if provisional:
            if credenciales.contra_cambiada != 0:
                raise HTTPException(409, detail="La contraseña provisional ya fue cambiada.")
        else:
            if credenciales.contra_cambiada != 1:
                raise HTTPException(409, detail="Primero cambia la contraseña provisional.")
            if not Contrasenas.comprobar(contrasena_actual, credenciales.contrasena):
                raise HTTPException(401, detail="La contraseña actual es incorrecta.")

        if Contrasenas.comprobar(contrasena_nueva, credenciales.contrasena):
            raise HTTPException(400, detail="La contraseña nueva debe ser diferente.")

        try:
            # Se abre con los datos anteriores y se vuelve a sellar después de actualizar el hash.
            llave = Confianza.llave(entidad)
            credenciales.contrasena = Contrasenas.guardar(contrasena_nueva)
            credenciales.contra_cambiada = 1
            Confianza(db).resellar(entidad, llave)
            db.commit()
        except InvalidTag:
            db.rollback()
            raise HTTPException(401, detail="La identidad no se pudo verificar.") from None
        except ValueError:
            db.rollback()
            raise HTTPException(401, detail="La identidad no tiene confianza vigente.") from None
        except SQLAlchemyError:
            db.rollback()
            raise HTTPException(503, detail="No se pudo actualizar la contraseña.") from None

        Auditoria.registrar("contrasena_cambiada", tipo=entidad.tipo, id_cliente=entidad.id_pub)
        return {"mensaje": "Contraseña actualizada correctamente. Inicia sesión de nuevo."}
