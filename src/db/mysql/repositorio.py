from dataclasses import dataclass
import secrets
import base64
from sqlalchemy import and_, or_, select
from .models import (Usuario, UsuarioNombre, Administrador, AdministradorNombre, Correo,
                     Contrasena, Dispositivo, DispositivoInfo, DispositivoSeguridad,
                     DispositivoRegistrado, Aplicacion, AplicacionInfo, AplicacionSeguridad,
                     AplicacionRegistrada, UsuarioDispositivo)

SIN_PERSONA = ('dispositivo', 'aplicacion')


@dataclass(frozen=True)
class Identidad:
    tipo: str
    fila: object
    seguridad: object
    info: object
    correo: str | None = None
    registrado_por: int | None = None

    @property
    def id_pub(self):
        return self.fila.id_pub

    @property
    def id_priv(self):
        return self.fila.id_priv

    @property
    def llave(self):
        return self.seguridad.llave_hmac_cifrada

    def alias(self):
        return {str(self.id_pub)} if self.tipo in SIN_PERSONA else {self.fila.usuario, self.correo}

    def publica(self):
        datos = {'id_pub': self.id_pub, 'activo': bool(self.fila.activo), 'nombre': self.info.nombre}
        if self.tipo == 'dispositivo':
            return {**datos, 'tipo_disp': self.info.tipo_disp}
        if self.tipo == 'aplicacion':
            return {**datos, 'tipo_app': self.info.tipo_app, 'origen_cors': self.info.origen_cors}
        datos['contra_cambiada'] = self.seguridad.contra_cambiada
        datos['foto_perfil'] = self.fila.foto_perfil
        if self.tipo == 'administrador':
            datos['es_master'] = bool(self.fila.es_master)
        return {**datos, 'usuario': self.fila.usuario, 'apellido': self.info.apellido, 'correo': self.correo,
                'fecha_registro': self.fila.fecha_registro.isoformat() if self.fila.fecha_registro else None}


class RepositorioIdentidades:
    personas = {'usuario': (Usuario, UsuarioNombre), 'administrador': (Administrador, AdministradorNombre)}

    def __init__(self, db):
        self.db = db

    @staticmethod
    def propietario(tabla, tipo, id_priv):
        if tipo == 'usuario':
            return (tabla.id_priv_usuario == id_priv, tabla.id_priv_admin.is_(None))
        return (tabla.id_priv_admin == id_priv, tabla.id_priv_usuario.is_(None))

    def tabla(self, tipo):
        if tipo == 'aplicacion':
            return Aplicacion
        return Dispositivo if tipo == 'dispositivo' else self.personas[tipo][0]

    def componer(self, tipo, fila):
        if fila is None:
            return None
        if tipo == 'dispositivo':
            datos = self.db.get(DispositivoInfo, fila.id_priv)
            seguridad = self.db.get(DispositivoSeguridad, fila.id_priv)
            registro = self.db.scalar(select(DispositivoRegistrado.id_priv_admin).where(
                DispositivoRegistrado.id_priv_dispositivo == fila.id_priv))
            return Identidad(tipo, fila, seguridad, datos, registrado_por=registro) if datos and seguridad else None
        if tipo == 'aplicacion':
            datos = self.db.get(AplicacionInfo, fila.id_priv)
            seguridad = self.db.get(AplicacionSeguridad, fila.id_priv)
            registro = self.db.scalar(select(AplicacionRegistrada.id_priv_admin).where(
                AplicacionRegistrada.id_priv_aplicacion == fila.id_priv))
            return Identidad(tipo, fila, seguridad, datos, registrado_por=registro) if datos and seguridad else None
        datos = self.db.get(self.personas[tipo][1], fila.id_priv)
        correo = self.db.scalar(select(Correo).where(*self.propietario(Correo, tipo, fila.id_priv)))
        seguridad = self.db.scalar(select(Contrasena).where(*self.propietario(Contrasena, tipo, fila.id_priv)))
        return Identidad(tipo, fila, seguridad, datos, correo.correo) if datos and correo and seguridad else None

    def por_id(self, tipo, id_pub):
        tabla = self.tabla(tipo)
        return self.componer(tipo, self.db.scalar(select(tabla).where(tabla.id_pub == id_pub)))

    def buscar_persona(self, tipo, alias):
        tabla = self.tabla(tipo)
        consulta = select(tabla).join(Correo, and_(*self.propietario(Correo, tipo, tabla.id_priv))).where(
            or_(Correo.correo == alias.strip().lower(), tabla.usuario == alias.strip())).limit(2)
        filas = list(self.db.scalars(consulta))
        return self.componer(tipo, filas[0]) if len(filas) == 1 else None

    def listar(self, tipo):
        tabla = self.tabla(tipo)
        return [e for fila in self.db.scalars(select(tabla).order_by(tabla.id_pub))
                if (e := self.componer(tipo, fila)) is not None]

    def ids(self, tabla):
        for _ in range(10):
            privado, publico = (secrets.randbelow(2**32 - 1) + 1 for _ in range(2))
            if privado != publico and self.db.get(tabla, privado) is None and self.db.scalar(
                    select(tabla.id_priv).where(tabla.id_pub == publico)) is None:
                return privado, publico
        raise RuntimeError('No se pudo asignar una identidad nueva.')

    def crear_persona(self, tipo, datos, hash_guardado, emitidos):
        # Inserta los datos declarados y los valores emitidos exclusivamente por la RoT.
        tabla, nombres = self.personas[tipo]
        correo = datos.correo.strip().lower()
        if self.db.scalar(select(Correo.id_priv).where(Correo.correo == correo)) is not None:
            raise ValueError('El correo ya está registrado.')
        if self.buscar_persona(tipo, correo):
            raise ValueError('El correo coincide con otro alias.')
        if datos.usuario is not None and self.buscar_persona(tipo, datos.usuario):
            raise ValueError('El usuario ya está registrado.')
        privado, publico = emitidos['id_priv'], emitidos['id_pub']
        campos = {'es_master': emitidos['es_master']} if tipo == 'administrador' else {}
        fila = tabla(id_priv=privado, id_pub=publico, usuario=emitidos['usuario'],
                     activo=emitidos['activo'], foto_perfil=None, **campos)
        self.db.add(fila)
        self.db.flush()
        propietario = {'id_priv_usuario': privado, 'id_priv_admin': None} if tipo == 'usuario' else {
            'id_priv_admin': privado, 'id_priv_usuario': None}
        info = nombres(id_priv=privado, nombre=datos.nombre, apellido=datos.apellido)
        seguridad = Contrasena(**propietario, contrasena=hash_guardado,
                                contra_cambiada=emitidos['contra_cambiada'], llave_hmac_cifrada=None)
        self.db.add_all([info, seguridad, Correo(**propietario, correo=correo)])
        self.db.flush()
        return Identidad(tipo, fila, seguridad, info, correo)

    def usuario_automatico(self, tipo, correo):
        base = correo.split('@', 1)[0][:30]
        usuario = base
        numero = 2
        while self.buscar_persona(tipo, usuario):
            sufijo = f'-{numero}'
            usuario = base[:30 - len(sufijo)] + sufijo
            numero += 1
        return usuario

    def crear_dispositivo(self, datos, admin, emitidos):
        # Si se solicita una asignación, validar al usuario antes de insertar el dispositivo.
        propietario = None
        if datos.id_pub_usuario is not None:
            propietario = self.por_id('usuario', datos.id_pub_usuario)
            if propietario is None or not propietario.fila.activo:
                raise ValueError('El usuario indicado no existe o no está activo.')

        privado, publico = emitidos['id_priv'], emitidos['id_pub']
        fila = Dispositivo(id_priv=privado, id_pub=publico, activo=emitidos['activo'])
        self.db.add(fila)
        self.db.flush()
        info = DispositivoInfo(id_priv=privado, nombre=datos.nombre, tipo_disp=datos.tipo_disp)
        seguridad = DispositivoSeguridad(id_priv=privado, llave_hmac_cifrada=None)
        relacion_admin = DispositivoRegistrado(id_priv_admin=admin.id_priv, id_priv_dispositivo=privado)
        self.db.add_all([info, seguridad, relacion_admin])
        if propietario is not None:
            self.db.add(UsuarioDispositivo(
                id_priv_usuario=propietario.id_priv,
                id_priv_dispositivo=privado,
                activo=1,
            ))
        self.db.flush()
        return Identidad('dispositivo', fila, seguridad, info, registrado_por=admin.id_priv)

    def crear_aplicacion(self, datos, admin, emitidos):
        if datos.origen_cors is not None and self.db.scalar(
                select(AplicacionInfo.id_priv).where(AplicacionInfo.origen_cors == datos.origen_cors)) is not None:
            raise ValueError('El origen CORS ya está registrado.')
        privado, publico = emitidos['id_priv'], emitidos['id_pub']
        fila = Aplicacion(id_priv=privado, id_pub=publico, activo=emitidos['activo'])
        self.db.add(fila)
        self.db.flush()
        info = AplicacionInfo(id_priv=privado, nombre=datos.nombre, tipo_app=datos.tipo_app,
                              origen_cors=datos.origen_cors)
        # La columna no admite NULL: marcador temporal sustituido por Confianza.establecer().
        seguridad = AplicacionSeguridad(
            id_priv=privado, llave_hmac_cifrada=base64.b64encode(secrets.token_bytes(60)).decode('ascii'))
        relacion = AplicacionRegistrada(id_priv_admin=admin.id_priv, id_priv_aplicacion=privado)
        self.db.add_all([info, seguridad, relacion])
        self.db.flush()
        return Identidad('aplicacion', fila, seguridad, info, registrado_por=admin.id_priv)
