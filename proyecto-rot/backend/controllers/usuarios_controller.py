from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from config import config
from db.mysql.repositorio import RepositorioIdentidades
from seguridad.redis import obtener_redis
from seguridad.confianza import Confianza, Contrasenas
from seguridad.provisional import generar_contrasena_provisional


class UsuariosController:
    tipo = 'usuario'

    def registrar(self, datos, db, responsable=None):
        if self.tipo == 'administrador' and (responsable is None or responsable.tipo != 'administrador'):
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        # Alta por la API (AltaPersona): no trae contraseña y el servidor genera una provisional.
        # Si el schema trae contraseña (consola), quien la escribió la conoce: también queda
        # como provisional (contra_cambiada = 0) y se le pedirá cambiarla en el primer inicio.
        contrasena = getattr(datos, 'contrasena', None)
        provisional = None
        if contrasena is None:
            provisional = contrasena = generar_contrasena_provisional()
        with obtener_redis().lock(config.prefijo + 'altas-personas', timeout=30, blocking_timeout=5):
            try:
                cuenta = RepositorioIdentidades(db).crear_persona(
                    self.tipo, datos, Contrasenas.guardar(contrasena), contra_cambiada=0)
                if responsable:
                    Confianza(db).establecer(cuenta, responsable)
                else:
                    db.commit()
                resultado = cuenta.publica()
                if provisional:
                    # Se entrega UNA vez por el canal cifrado; no se guarda ni se audita.
                    # Cuando exista el módulo de correo, se envía desde aquí.
                    resultado['contrasena_provisional'] = provisional
                return resultado
            except (ValueError, IntegrityError) as error:
                db.rollback()
                raise HTTPException(409, detail='No se pudo registrar: revisa el correo y el nombre de usuario.') from error

    @staticmethod
    def listar(db):
        return [entidad.publica() for entidad in RepositorioIdentidades(db).listar('usuario')]
