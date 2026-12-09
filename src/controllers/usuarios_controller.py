from fastapi import HTTPException
from cryptography.exceptions import InvalidTag
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from config import config
from db.mysql.models import Contrasena
from db.mysql.repositorio import RepositorioIdentidades
from db.redis.connection import redis_client
from seguridad.confianza import Confianza, Contrasenas
from seguridad.almacen_llaves import AlmacenLlaves
from seguridad.protocolo import Protocolo
from schemas.usuario_schema import UsuarioPerfilActualizar
from servicios.correo import Correo


class UsuariosController:
    tipo = 'usuario'

    def registrar(self, datos, db, responsable=None):
        if self.tipo == 'administrador' and (responsable is None or responsable.tipo != 'administrador'):
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        with redis_client.lock(config.prefijo + 'altas-personas', timeout=30, blocking_timeout=5):
            repo = RepositorioIdentidades(db)
            # El login busca el alias en administradores y en usuarios: no puede repetirse entre ambos.
            otro = 'usuario' if self.tipo == 'administrador' else 'administrador'
            for alias in (datos.correo, datos.usuario):
                if alias and (repo.buscar_persona(self.tipo, alias) or repo.buscar_persona(otro, alias)):
                    campo = 'correo' if alias == datos.correo else 'nombre de usuario'
                    raise HTTPException(409, detail=f'El {campo} "{alias}" ya pertenece a otra cuenta.')
            try:
                cuenta = repo.crear_persona(self.tipo, datos, Contrasenas.guardar(datos.contrasena))
                if responsable:
                    # Vincula la identidad (llave en el almacén del cliente) y la deja activa.
                    Confianza(db).establecer(cuenta, responsable)
                else:
                    db.commit()
                publica = cuenta.publica()
            except IntegrityError as error:
                db.rollback()
                raise HTTPException(409, detail='No se pudo registrar: el correo o el nombre de usuario ya existen.') from error
            except ValueError as error:
                db.rollback()
                # Mensajes del repositorio (correo/usuario repetido) o del almacén de identidades.
                motivo = str(error) or 'revisa el correo y el nombre de usuario.'
                if 'alias local' in motivo:
                    motivo = ('ya existe una identidad guardada con ese correo o usuario en la carpeta '
                              'IOT_CLIENTE_DIR. Usa otro o elimina ese archivo de identidad antiguo.')
                raise HTTPException(409, detail=f'No se pudo registrar: {motivo}') from error
        if responsable:
            # El correo se envía después del commit: si falla, la cuenta ya existe y se informa.
            publica['correo_enviado'] = Correo.enviar_bienvenida(
                cuenta.correo, datos.nombre, cuenta.fila.usuario, datos.contrasena, self.tipo)
        return publica

    @staticmethod
    def listar(db):
        return [entidad.publica() for entidad in RepositorioIdentidades(db).listar('usuario')]

    def cambiar_estado(self, id_pub, activo, db, responsable):
        """Activa o desactiva una cuenta de este tipo. Al activar una cuenta sin llave, la vincula."""
        if responsable.tipo != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador.')
        destino = RepositorioIdentidades(db).por_id(self.tipo, id_pub)
        if destino is None:
            raise HTTPException(404, detail='Cuenta no encontrada.')
        if activo and not destino.llave:
            # Cuentas creadas sin vincular (p. ej. con el registro público) obtienen aquí su identidad.
            Confianza(db).establecer(destino, responsable)
        else:
            destino.fila.activo = int(activo)
            db.commit()
        if not activo:
            Confianza.invalidar(destino)
        return {'id_pub': destino.id_pub, 'activo': bool(destino.fila.activo)}

    def actualizar_perfil(self, datos, db, entidad):
        if self.tipo != 'usuario' or entidad.tipo != 'usuario':
            raise HTTPException(403, detail='Esta operación solo está disponible para usuarios.')
        cambio = UsuarioPerfilActualizar.model_validate(datos)
        if not Contrasenas.comprobar(cambio.contrasena_actual, entidad.seguridad.contrasena):
            raise HTTPException(401, detail='La contraseña actual es incorrecta.')
        try:
            llave = Confianza.llave(entidad)
        except (ValueError, InvalidTag):
            raise HTTPException(401, detail='La identidad no tiene confianza vigente.') from None
        # Los campos omitidos conservan su valor actual.
        campos = cambio.model_dump(exclude_unset=True, exclude={'contrasena_actual'})
        usuario = campos.get('usuario', entidad.fila.usuario)
        identidad = {'id_cliente': entidad.id_pub, 'llave': Protocolo.base64(llave)}
        with redis_client.lock(config.prefijo + 'altas-personas', timeout=30, blocking_timeout=5):
            try:
                repo = RepositorioIdentidades(db)
                if 'usuario' in campos:
                    for tipo in ('usuario', 'administrador'):
                        for cuenta in repo.listar(tipo):
                            if cuenta.tipo == entidad.tipo and cuenta.id_priv == entidad.id_priv:
                                continue
                            if any(alias and alias.casefold() == usuario.casefold() for alias in cuenta.alias()):
                                raise HTTPException(409, detail='El nombre de usuario ya está registrado.')

                with AlmacenLlaves('usuario').actualizar_aliases(
                    entidad.alias(), {usuario, entidad.correo}, identidad
                ):
                    if 'usuario' in campos:
                        entidad.fila.usuario = usuario
                    for campo in ('nombre', 'apellido'):
                        if campo in campos:
                            setattr(entidad.info, campo, campos[campo])
                    db.commit()
                return repo.por_id('usuario', entidad.id_pub).publica()
            except HTTPException:
                db.rollback()
                raise
            except IntegrityError as error:
                db.rollback()
                raise HTTPException(409, detail='El nombre de usuario ya está registrado.') from error
            except SQLAlchemyError:
                db.rollback()
                raise
            except ValueError as error:
                db.rollback()
                raise HTTPException(409, detail='No se pudo actualizar el perfil.') from error

    def cambiar_contrasena_perfil(self, datos, db, entidad):
        # Punto de integración de la función pendiente. Por ahora reutiliza el método actual.
        from schemas.administrador_schema import AdministradorContrasenaPerfil
        cambio = AdministradorContrasenaPerfil.model_validate(datos)
        return self.cambiar_contrasena(cambio.contrasena_nueva, db, entidad,
                                      provisional=False, contrasena_actual=cambio.contrasena_actual)

    def cambiar_contrasena(self, contrasena_nueva, db, entidad, *, provisional, contrasena_actual=None):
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
        credenciales.contrasena = Contrasenas.guardar(contrasena_nueva)
        credenciales.contra_cambiada = 1
        db.commit()
        return {'mensaje': 'Contrasena actualizada correctamente.'}