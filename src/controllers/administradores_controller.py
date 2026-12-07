from db.mysql.repositorio import Identidad, RepositorioIdentidades
from seguridad.confianza import Confianza
from seguridad.almacen_llaves import AlmacenLlaves
from seguridad.protocolo import Protocolo
import os
import secrets

from fastapi import HTTPException
from pwdlib import PasswordHash

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from db.mysql.models import (
    Administrador,
    AdministradorNombre,
    Correo,
    Contrasena,
    Instalacion,
)

from schemas.administrador_schema import (
    AdministradorRegistroRequest,
    AdministradorLoginRequest,
    AdministradorConsultaCorreo,
    AdministradorListado,
    AdministradorResponse,
    AdministradorLoginResponse,
    AdministradorActivoActualizar,
    AdministradorActivoResponse,
    AdministradorPerfilResponse,
    AdministradorPerfilActualizar,
    AdministradorContrasenaResponse
)

from redis.exceptions import RedisError

from db.redis.session_repository import crear_sesion

from controllers.sesiones_controller import sesiones_controller

password_hash = PasswordHash.recommended()


class AdministradoresController:

    # ============================
    # GENERAR IDENTIFICADORES
    # ============================

    def generar_id(self) -> int:
        return secrets.randbelow(4294967295) + 1

    # ============================
    # VALIDAR ADMINISTRADOR ACTIVO
    # ============================

    def validar_administrador_activo(
            self,
            session_id: str | None,
            db: Session
    ) -> Administrador:

        if isinstance(session_id, Identidad):
            if session_id.tipo != 'administrador':
                raise HTTPException(403, detail='Se requiere un administrador.')
            Confianza.llave(session_id)
            return session_id.fila

        sesion = sesiones_controller.consultar_sesion(
            session_id
        )

        if sesion["tipo_cuenta"] != "administrador":
            raise HTTPException(
                status_code=403,
                detail="Se requiere una cuenta de administrador"
            )

        administrador = db.scalar(
            select(Administrador).where(
                Administrador.id_pub == sesion["id_pub"],
                Administrador.activo == 1
            )
        )

        if administrador is None:
            raise HTTPException(
                status_code=403,
                detail="El administrador no existe o está desactivado"
            )

        return administrador


    # ============================
    # VALIDAR ADMINISTRADOR MASTER
    # ============================

    def validar_master(
            self,
            session_id: str | None,
            db: Session
    ) -> Administrador:

        administrador = self.validar_administrador_activo(
            session_id,
            db
        )

        if administrador.es_master != 1:
            raise HTTPException(
                status_code=403,
                detail="Se requieren permisos de administrador master"
            )

        instalacion = db.get(
            Instalacion,
            1
        )

        if instalacion is None:
            raise HTTPException(
                status_code=404,
                detail="La instalación no está inicializada"
            )

        if (
                instalacion.id_priv_admin_master
                != administrador.id_priv
        ):
            raise HTTPException(
                status_code=403,
                detail="El administrador no está vinculado a la instalación"
            )

        return administrador

    # ============================
    # CONSULTA BASE ORM
    # ============================

    def consulta_administradores(self):

        return (
            select(
                Administrador.id_pub,
                Administrador.usuario,
                Administrador.activo,
                Administrador.es_master,
                Administrador.fecha_registro,
                AdministradorNombre.nombre,
                AdministradorNombre.apellido,
                Correo.correo
            )
            .select_from(Administrador)
            .join(
                AdministradorNombre,
                AdministradorNombre.id_priv
                == Administrador.id_priv
            )
            .join(
                Correo,
                Correo.id_priv_admin
                == Administrador.id_priv
            )
        )

    # ============================
    # REGISTRAR ADMINISTRADOR
    # ============================

    # ============================
    # REGISTRAR ADMINISTRADOR
    # ============================

    def crear_administrador(
            self,
            datos: AdministradorRegistroRequest,
            db: Session,
            session_id: str | None
    ) -> AdministradorResponse:

        # Bloqueo exclusivo para serializar
        # los registros de administradores.
        nombre_bloqueo = "iot2:registro_administradores"

        # El bloqueo utiliza una conexión separada
        # para conservarlo durante db.commit().
        with db.get_bind().connect() as conexion_bloqueo:

            try:
                bloqueo = conexion_bloqueo.scalar(
                    text("SELECT GET_LOCK(:nombre, 10)"),
                    {"nombre": nombre_bloqueo}
                )

            except SQLAlchemyError as error:
                raise HTTPException(
                    status_code=503,
                    detail="No se pudo obtener el bloqueo de registro"
                ) from error

            if bloqueo != 1:
                raise HTTPException(
                    status_code=503,
                    detail="El registro está ocupado. Intenta nuevamente."
                )

            # ============================
            # DETERMINAR ADMINISTRADOR MASTER
            # ============================

            existe_admin = db.scalar(
                select(Administrador.id_priv).limit(1)
            )

            if existe_admin is None:

                habilitado = False  # El primer máster se crea durante el despliegue.

                if not habilitado:
                    raise HTTPException(
                        status_code=403,
                        detail="Inicialización de administrador master deshabilitada"
                    )

                es_master = 1

            else:

                # Solamente el master puede crear
                # nuevos administradores.
                self.validar_master(
                    session_id,
                    db
                )

                es_master = 0

            try:
                # ============================
                # VALIDAR CORREO
                # ============================

                existe_correo = db.scalar(
                    select(Correo.id_priv).where(
                        Correo.correo == datos.correo
                    )
                )

                if existe_correo is not None:
                    raise HTTPException(
                        status_code=409,
                        detail="El correo ya está registrado"
                    )

                # ============================
                # VALIDAR NOMBRE DE USUARIO
                # ============================

                existe_usuario = db.scalar(
                    select(Administrador.id_priv).where(
                        Administrador.usuario == datos.usuario
                    )
                )

                if existe_usuario is not None:
                    raise HTTPException(
                        status_code=409,
                        detail="El nombre de usuario ya está registrado"
                    )

                hash_guardado = password_hash.hash(
                    datos.contrasena
                )

                # ============================
                # REGISTRAR ADMINISTRADOR
                # ============================

                for _ in range(5):

                    id_priv = self.generar_id()
                    id_pub = self.generar_id()

                    try:
                        administrador = Administrador(
                            id_priv=id_priv,
                            id_pub=id_pub,
                            usuario=datos.usuario,
                            activo=1,
                            es_master=es_master
                        )

                        db.add(administrador)
                        db.flush()

                        # ============================
                        # INICIALIZAR INSTALACIÓN
                        # ============================

                        if es_master == 1:
                            instalacion = Instalacion(
                                id_install=1,
                                instalacion_asegurada=0,
                                id_priv_admin_master=id_priv
                            )

                            db.add(instalacion)

                        db.add_all([
                            AdministradorNombre(
                                id_priv=id_priv,
                                nombre=datos.nombre,
                                apellido=datos.apellido
                            ),

                            Correo(
                                id_priv_usuario=None,
                                id_priv_admin=id_priv,
                                correo=datos.correo
                            ),

                            Contrasena(
                                id_priv_usuario=None,
                                id_priv_admin=id_priv,
                                contrasena=hash_guardado,
                                contra_cambiada=0,
                                llave_hmac_cifrada=None
                            )
                        ])

                        # Guardar todas las tablas
                        # en una sola transacción.
                        # La misma alta del ZIP termina vinculando la llave de identidad.
                        db.flush()
                        repo = RepositorioIdentidades(db)
                        responsable = session_id if isinstance(session_id, Identidad) else repo.componer(
                            'administrador', self.validar_master(session_id, db))
                        Confianza(db).establecer(repo.componer('administrador', administrador), responsable)
                        db.refresh(administrador)

                        return AdministradorResponse(
                            id_pub=administrador.id_pub,
                            usuario=administrador.usuario,
                            nombre=datos.nombre,
                            apellido=datos.apellido,
                            correo=datos.correo,
                            activo=bool(administrador.activo),
                            es_master=bool(administrador.es_master),
                            fecha_registro=administrador.fecha_registro
                        )

                    except IntegrityError as error:

                        db.rollback()

                        # Comprobar correo duplicado
                        correo_ocupado = db.scalar(
                            select(Correo.id_priv).where(
                                Correo.correo == datos.correo
                            )
                        )

                        if correo_ocupado is not None:
                            raise HTTPException(
                                status_code=409,
                                detail="El correo ya está registrado"
                            ) from error

                        # Comprobar colisiones de ID
                        id_priv_ocupado = (
                                db.get(Administrador, id_priv)
                                is not None
                        )

                        id_pub_ocupado = db.scalar(
                            select(Administrador.id_priv).where(
                                Administrador.id_pub == id_pub
                            )
                        ) is not None

                        if id_priv_ocupado or id_pub_ocupado:
                            continue

                        raise HTTPException(
                            status_code=409,
                            detail="Conflicto al registrar el administrador"
                        ) from error

                raise HTTPException(
                    status_code=500,
                    detail="No se pudieron asignar identificadores únicos"
                )

            except SQLAlchemyError as error:

                db.rollback()

                raise HTTPException(
                    status_code=503,
                    detail="No se pudo guardar el administrador"
                ) from error

            finally:
                # Liberar el bloqueo, tanto si
                # el registro fue exitoso como si falló.
                try:
                    conexion_bloqueo.scalar(
                        text("SELECT RELEASE_LOCK(:nombre)"),
                        {"nombre": nombre_bloqueo}
                    )

                except SQLAlchemyError:
                    # Evitar reutilizar una conexión que
                    # pudiera conservar el bloqueo.
                    conexion_bloqueo.invalidate()


    # ============================
    # LOGIN DE ADMINISTRADOR
    # ============================

    def validar_administrador(
            self,
            datos: AdministradorLoginRequest,
            db: Session
    ) -> tuple[AdministradorLoginResponse, str]:

        consulta = (
            self.consulta_administradores()
            .add_columns(
                Contrasena.contrasena.label(
                    "hash_guardado"
                ),
                Contrasena.contra_cambiada
            )
            .join(
                Contrasena,
                Contrasena.id_priv_admin
                == Administrador.id_priv
            )
            .where(
                Correo.correo == datos.correo if datos.correo is not None else Administrador.usuario == datos.usuario
            )
        )

        fila = db.execute(
            consulta
        ).mappings().first()

        error_login = HTTPException(
            status_code=401,
            detail="Correo o contraseña incorrectos"
        )

        if fila is None:
            raise error_login

        if not bool(fila["activo"]):
            raise error_login

        hash_almacenado = fila["hash_guardado"]

        if not hash_almacenado.startswith("$argon2id$"):
            raise error_login

        if not password_hash.verify(
                datos.contrasena,
                hash_almacenado
        ):
            raise error_login

        # ============================
        # RESPUESTA DEL LOGIN
        # ============================

        resultado = AdministradorLoginResponse(
            id_pub=fila["id_pub"],
            usuario=fila["usuario"],
            nombre=fila["nombre"],
            apellido=fila["apellido"],
            correo=fila["correo"],
            contra_cambiada=fila["contra_cambiada"],
            es_master=bool(fila["es_master"])
        )

        # ============================
        # CREAR SESIÓN REDIS
        # ============================

        try:
            from controllers.identidad_controller import IdentidadesController
            session_id = IdentidadesController.crear_sesion('administrador', resultado.id_pub, db)

        except RedisError as error:
            raise HTTPException(
                status_code=503,
                detail="No se pudo crear la sesión en Redis"
            ) from error

        return resultado, session_id


    # ============================
    # LISTAR ADMINISTRADORES
    # ============================

    def listar_administradores(
            self,
            datos: AdministradorListado,
            db: Session,
            session_id: str | None
    ) -> list[AdministradorResponse]:

        # Verificar permisos master.
        self.validar_master(
            session_id,
            db
        )

        consulta = (
            self.consulta_administradores()
            .order_by(Administrador.id_pub)
            .limit(datos.limite)
        )

        filas = db.execute(
            consulta
        ).mappings().all()

        return [
            AdministradorResponse(**dict(fila))
            for fila in filas
        ]

    # ============================
    # CONSULTAR POR CORREO
    # ============================

    def obtener_administrador_por_correo(
        self,
        datos: AdministradorConsultaCorreo,
        db: Session
    ) -> AdministradorResponse:

        consulta = (
            self.consulta_administradores()
            .where(
                Correo.correo == datos.correo
            )
        )

        fila = db.execute(
            consulta
        ).mappings().first()

        if fila is None:
            raise HTTPException(
                status_code=404,
                detail="Administrador no encontrado"
            )

        return AdministradorResponse(**dict(fila))

    # ============================
    # CAMBIAR ESTADO ADMINISTRADOR
    # ============================

    def cambiar_estado_administrador(
            self,
            id_pub: int,
            datos: AdministradorActivoActualizar,
            db: Session,
            session_id: str | None
    ) -> AdministradorActivoResponse:

        try:

            # Validar permisos de administrador master.
            self.validar_master(
                session_id,
                db
            )

            # Buscar al administrador mediante su ID público.
            administrador = db.scalar(
                select(Administrador).where(
                    Administrador.id_pub == id_pub
                )
            )

            if administrador is None:
                raise HTTPException(
                    status_code=404,
                    detail="Administrador no encontrado"
                )

            # Impedir la desactivación del administrador master.
            if administrador.es_master == 1 and not datos.activo:
                raise HTTPException(
                    status_code=403,
                    detail="No se puede desactivar al administrador master"
                )

            # Actualizar el estado mediante ORM.
            administrador.activo = int(datos.activo)

            resultado = AdministradorActivoResponse(
                id_pub=administrador.id_pub,
                activo=bool(administrador.activo)
            )

            db.commit()

            return resultado

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudo actualizar el estado del administrador"
            ) from error

    # ============================
    # RECUPERAR DATOS DEL PERFIL
    # ============================

    def obtener_datos_perfil(
        self,
        id_priv: int,
        db: Session
    ) -> AdministradorPerfilResponse:

        consulta = (
            self.consulta_administradores()
            .add_columns(
                Contrasena.contra_cambiada
            )
            .join(
                Contrasena,
                Contrasena.id_priv_admin
                == Administrador.id_priv
            )
            .where(
                Administrador.id_priv == id_priv
            )
        )

        fila = db.execute(
            consulta
        ).mappings().first()

        if fila is None:
            raise HTTPException(
                status_code=404,
                detail="Perfil del administrador no encontrado"
            )

        return AdministradorPerfilResponse(
            **dict(fila)
        )

    # ============================
    # CONSULTAR PERFIL
    # ============================

    def consultar_perfil(
            self,
            session_id: str | None,
            db: Session
    ) -> AdministradorPerfilResponse:

        try:

            administrador = self.validar_administrador_activo(
                session_id,
                db
            )

            return self.obtener_datos_perfil(
                administrador.id_priv,
                db
            )

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudo consultar el perfil"
            ) from error

    # ============================
    # ACTUALIZAR PERFIL
    # ============================

    def actualizar_perfil(
            self,
            datos: AdministradorPerfilActualizar,
            db: Session,
            session_id: str | None
    ) -> AdministradorPerfilResponse:

        try:

            # ============================
            # VALIDAR ADMINISTRADOR
            # ============================

            administrador = self.validar_administrador_activo(
                session_id,
                db
            )

            # ============================
            # RECUPERAR CONTRASEÑA
            # ============================

            hash_almacenado = db.scalar(
                select(Contrasena.contrasena).where(
                    Contrasena.id_priv_admin
                    == administrador.id_priv
                )
            )

            error_contrasena = HTTPException(
                status_code=401,
                detail="La contraseña actual es incorrecta"
            )

            if not hash_almacenado:
                raise error_contrasena

            if not hash_almacenado.startswith("$argon2id$"):
                raise error_contrasena

            if not password_hash.verify(
                    datos.contrasena_actual,
                    hash_almacenado
            ):
                raise error_contrasena

            # ============================
            # RECUPERAR NOMBRE Y APELLIDO
            # ============================

            nombres = db.get(
                AdministradorNombre,
                administrador.id_priv
            )

            if nombres is None:
                raise HTTPException(
                    status_code=404,
                    detail="No se encontraron los nombres del administrador"
                )

            # ============================
            # RECUPERAR CORREO ACTUAL
            # ============================

            correo_actual = db.scalar(
                select(Correo).where(
                    Correo.id_priv_admin
                    == administrador.id_priv
                )
            )

            if correo_actual is None:
                raise HTTPException(
                    status_code=404,
                    detail="No se encontró el correo del administrador"
                )

            # ============================
            # VERIFICAR USUARIO DUPLICADO
            # ============================

            existe_usuario = db.scalar(
                select(Administrador.id_priv)
                .where(
                    Administrador.usuario == datos.usuario,
                    Administrador.id_priv != administrador.id_priv
                )
                .limit(1)
            )

            if existe_usuario is not None:
                raise HTTPException(
                    status_code=409,
                    detail="El nombre de usuario ya está registrado"
                )

            # ============================
            # VERIFICAR CORREO DUPLICADO
            # ============================

            existe_correo = db.scalar(
                select(Correo.id_priv)
                .where(
                    Correo.correo == datos.correo,
                    Correo.id_priv != correo_actual.id_priv
                )
                .limit(1)
            )

            if existe_correo is not None:
                raise HTTPException(
                    status_code=409,
                    detail="El correo ya está registrado"
                )

            # ============================
            # ACTUALIZAR ADMINISTRADOR
            # ============================

            # Conserva la llave compartida al cambiar usuario o correo del perfil.
            identidad = RepositorioIdentidades(db).componer('administrador', administrador)
            copia = {'id_cliente': identidad.id_pub, 'llave': Protocolo.base64(Confianza.llave(identidad))}
            with AlmacenLlaves('administrador').actualizar_aliases(
                    identidad.alias(), {datos.usuario, datos.correo}, copia):
                administrador.usuario = datos.usuario

                # ============================
                # ACTUALIZAR NOMBRE Y APELLIDO
                # ============================

                nombres.nombre = datos.nombre
                nombres.apellido = datos.apellido

                # ============================
                # ACTUALIZAR CORREO
                # ============================

                correo_actual.correo = datos.correo

                # ============================
                # GUARDAR MODIFICACIONES
                # ============================

                db.flush()

                resultado = self.obtener_datos_perfil(
                    administrador.id_priv,
                    db
                )

                db.commit()

                return resultado.model_dump(mode='json') if isinstance(session_id, Identidad) else resultado

        except HTTPException:

            db.rollback()
            raise

        except IntegrityError as error:

            db.rollback()

            raise HTTPException(
                status_code=409,
                detail="Conflicto con los datos del perfil"
            ) from error

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudo actualizar el perfil"
            ) from error


    # ============================
    # CAMBIAR CONTRASEÑA
    # ============================

    def cambiar_contrasena(
            self,
            contrasena_nueva: str,
            db: Session,
            session_id: str | None,
            *,
            provisional: bool,
            contrasena_actual: str | None = None
    ) -> AdministradorContrasenaResponse:

        try:

            # ============================
            # VALIDAR ADMINISTRADOR
            # ============================

            administrador = self.validar_administrador_activo(
                session_id,
                db
            )

            # ============================
            # RECUPERAR CONTRASEÑA MEDIANTE ORM
            # ============================

            credenciales = db.scalar(
                select(Contrasena)
                .where(
                    Contrasena.id_priv_admin
                    == administrador.id_priv
                )
                .with_for_update()
            )

            if credenciales is None:
                raise HTTPException(
                    status_code=404,
                    detail="No se encontraron las credenciales"
                )

            # ============================
            # VALIDAR TIPO DE CAMBIO
            # ============================

            if provisional:

                if credenciales.contra_cambiada != 0:
                    raise HTTPException(
                        status_code=409,
                        detail="La contraseña provisional ya fue cambiada"
                    )

            else:

                if credenciales.contra_cambiada != 1:
                    raise HTTPException(
                        status_code=409,
                        detail="Primero debes cambiar la contraseña provisional"
                    )

            # ============================
            # RECUPERAR HASH ALMACENADO
            # ============================

            hash_almacenado = credenciales.contrasena

            if not hash_almacenado or not hash_almacenado.startswith(
                    "$argon2id$"
            ):
                raise HTTPException(
                    status_code=503,
                    detail="Las credenciales almacenadas no son válidas"
                )

            # ============================
            # VERIFICAR CONTRASEÑA ACTUAL
            # ============================

            if not provisional:

                if not contrasena_actual or not password_hash.verify(
                        contrasena_actual,
                        hash_almacenado
                ):
                    raise HTTPException(
                        status_code=401,
                        detail="La contraseña actual es incorrecta"
                    )

            # ============================
            # EVITAR REPETIR CONTRASEÑA
            # ============================

            if password_hash.verify(
                    contrasena_nueva,
                    hash_almacenado
            ):
                raise HTTPException(
                    status_code=400,
                    detail="La nueva contraseña debe ser diferente a la actual"
                )

            # ============================
            # GENERAR NUEVO HASH ARGON2ID
            # ============================

            hash_nuevo = password_hash.hash(
                contrasena_nueva
            )

            # ============================
            # ACTUALIZAR MEDIANTE ORM
            # ============================

            credenciales.contrasena = hash_nuevo
            credenciales.contra_cambiada = 1

            db.commit()

            return AdministradorContrasenaResponse(
                mensaje="Contraseña actualizada correctamente"
            )

        except HTTPException:

            db.rollback()
            raise

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudo actualizar la contraseña"
            ) from error

    # ============================
    # CAMBIAR CONTRASEÑA
    # ============================

    def cambiar_contrasena(
            self,
            contrasena_nueva: str,
            db: Session,
            session_id: str | None,
            *,
            provisional: bool,
            contrasena_actual: str | None = None
    ) -> AdministradorContrasenaResponse:

        try:

            # ============================
            # VALIDAR ADMINISTRADOR
            # ============================

            administrador = self.validar_administrador_activo(
                session_id,
                db
            )

            # ============================
            # RECUPERAR CONTRASEÑA MEDIANTE ORM
            # ============================

            credenciales = db.scalar(
                select(Contrasena)
                .where(
                    Contrasena.id_priv_admin
                    == administrador.id_priv
                )
                .with_for_update()
            )

            if credenciales is None:
                raise HTTPException(
                    status_code=404,
                    detail="No se encontraron las credenciales"
                )

            # ============================
            # VALIDAR TIPO DE CAMBIO
            # ============================

            if provisional:

                if credenciales.contra_cambiada != 0:
                    raise HTTPException(
                        status_code=409,
                        detail="La contraseña provisional ya fue cambiada"
                    )

            else:

                if credenciales.contra_cambiada != 1:
                    raise HTTPException(
                        status_code=409,
                        detail="Primero debes cambiar la contraseña provisional"
                    )

            # ============================
            # RECUPERAR HASH ALMACENADO
            # ============================

            hash_almacenado = credenciales.contrasena

            if not hash_almacenado or not hash_almacenado.startswith(
                    "$argon2id$"
            ):
                raise HTTPException(
                    status_code=503,
                    detail="Las credenciales almacenadas no son válidas"
                )

            # ============================
            # VERIFICAR CONTRASEÑA ACTUAL
            # ============================

            if not provisional:

                if not contrasena_actual or not password_hash.verify(
                        contrasena_actual,
                        hash_almacenado
                ):
                    raise HTTPException(
                        status_code=401,
                        detail="La contraseña actual es incorrecta"
                    )

            # ============================
            # EVITAR REPETIR CONTRASEÑA
            # ============================

            if password_hash.verify(
                    contrasena_nueva,
                    hash_almacenado
            ):
                raise HTTPException(
                    status_code=400,
                    detail="La nueva contraseña debe ser diferente a la actual"
                )

            # ============================
            # GENERAR NUEVO HASH ARGON2ID
            # ============================

            hash_nuevo = password_hash.hash(
                contrasena_nueva
            )

            # ============================
            # ACTUALIZAR MEDIANTE ORM
            # ============================

            credenciales.contrasena = hash_nuevo
            credenciales.contra_cambiada = 1

            db.commit()

            return AdministradorContrasenaResponse(
                mensaje="Contraseña actualizada correctamente"
            )

        except HTTPException:

            db.rollback()
            raise

        except SQLAlchemyError as error:

            db.rollback()

            raise HTTPException(
                status_code=503,
                detail="No se pudo actualizar la contraseña"
            ) from error
    def registrar(self, datos, db, responsable):
        # Reutiliza el registro original y sus comprobaciones de máster.
        modelo = AdministradorRegistroRequest.model_validate(datos.model_dump())
        return self.crear_administrador(modelo, db, responsable).model_dump(mode='json')

administradores_controller = AdministradoresController()
