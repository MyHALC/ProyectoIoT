"""Asignación de dispositivos ya registrados a usuarios o administradores.

  POST /api/dispositivos/{id_pub}/asignar       acción cifrada asignar_dispositivo
  POST /api/dispositivos/{id_pub}/asignaciones  acción cifrada asignaciones_dispositivo

Permisos:
  - Solo administradores (la ruta exige sesión de administrador).
  - El administrador debe administrar el dispositivo (lo registró o lo tiene asignado); el máster, todos.
  - Asignar a un USUARIO: cualquier administrador que administre el dispositivo.
  - Asignar a un ADMINISTRADOR: solo el máster (igual que registrar administradores).
No cambia dispositivos_registrados ni el sello de la llave del dispositivo: la asignación vive en
usuarios_dispositivos y administradores_dispositivos.
"""
from fastapi import HTTPException
from sqlalchemy import select

from db.mysql.models import (Administrador, AdministradorDispositivo, DispositivoRegistrado, Usuario,
                             UsuarioDispositivo)
from db.mysql.repositorio import RepositorioIdentidades
from schemas.asignacion_schema import AsignacionDispositivo, ConsultaAsignaciones
from seguridad.auditoria import Auditoria

from .permisos_dispositivos import administra


def _cuenta(identidad, **extra):
    datos = identidad.publica()
    return {'id_pub': datos['id_pub'], 'nombre': datos.get('nombre'), 'apellido': datos.get('apellido'),
            'usuario': datos.get('usuario'), 'correo': datos.get('correo'), 'activo': datos['activo'], **extra}


class AsignacionesController:
    @staticmethod
    def _dispositivo_administrado(id_pub, db, responsable):
        if responsable.tipo != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        dispositivo = RepositorioIdentidades(db).por_id('dispositivo', id_pub)
        if dispositivo is None or (not responsable.fila.es_master
                                   and not administra(db, responsable, dispositivo.id_priv)):
            raise HTTPException(404, detail='Dispositivo no encontrado.')
        return dispositivo

    def asignar(self, datos, db, responsable):
        solicitud = AsignacionDispositivo.model_validate(datos)
        dispositivo = self._dispositivo_administrado(solicitud.id_pub, db, responsable)
        repo = RepositorioIdentidades(db)

        if solicitud.tipo_cuenta == 'administrador':
            if not responsable.fila.es_master:
                raise HTTPException(403, detail='Solo el máster puede asignar dispositivos a administradores.')
            cuenta = repo.por_id('administrador', solicitud.id_pub_cuenta)
            if cuenta is None:
                raise HTTPException(404, detail='Administrador no encontrado.')
            if cuenta.fila.es_master:
                raise HTTPException(422, detail='El máster ya administra todos los dispositivos.')
            if db.get(DispositivoRegistrado, (cuenta.id_priv, dispositivo.id_priv)) is not None:
                raise HTTPException(422, detail='Ese administrador registró el dispositivo; ya lo administra.')
            tabla, columna = AdministradorDispositivo, 'id_priv_admin'
        else:
            cuenta = repo.por_id('usuario', solicitud.id_pub_cuenta)
            if cuenta is None:
                raise HTTPException(404, detail='Usuario no encontrado.')
            tabla, columna = UsuarioDispositivo, 'id_priv_usuario'

        if solicitud.activo and not cuenta.fila.activo:
            raise HTTPException(422, detail='La cuenta indicada no está activa.')

        fila = db.get(tabla, (cuenta.id_priv, dispositivo.id_priv))
        if fila is None:
            if not solicitud.activo:
                raise HTTPException(404, detail='El dispositivo no estaba asignado a esa cuenta.')
            db.add(tabla(**{columna: cuenta.id_priv, 'id_priv_dispositivo': dispositivo.id_priv, 'activo': 1}))
        else:
            fila.activo = int(solicitud.activo)
        db.commit()

        Auditoria.registrar('dispositivo_asignado' if solicitud.activo else 'asignacion_retirada',
                           tipo='dispositivo', id_cliente=dispositivo.id_pub, cuenta=solicitud.tipo_cuenta,
                           id_cuenta=cuenta.id_pub, responsable=responsable.id_pub)
        return {'id_pub': dispositivo.id_pub, 'tipo_cuenta': solicitud.tipo_cuenta,
                'id_pub_cuenta': cuenta.id_pub, 'activo': solicitud.activo}

    def consultar(self, datos, db, responsable):
        consulta = ConsultaAsignaciones.model_validate(datos)
        dispositivo = self._dispositivo_administrado(consulta.id_pub, db, responsable)
        repo = RepositorioIdentidades(db)

        usuarios = []
        for id_priv in db.scalars(select(UsuarioDispositivo.id_priv_usuario).where(
                UsuarioDispositivo.id_priv_dispositivo == dispositivo.id_priv, UsuarioDispositivo.activo == 1)):
            identidad = repo.componer('usuario', db.get(Usuario, id_priv))
            if identidad is not None:
                usuarios.append(_cuenta(identidad))

        administradores = []
        registrador = db.scalar(select(DispositivoRegistrado.id_priv_admin).where(
            DispositivoRegistrado.id_priv_dispositivo == dispositivo.id_priv))
        asignados = db.scalars(select(AdministradorDispositivo.id_priv_admin).where(
            AdministradorDispositivo.id_priv_dispositivo == dispositivo.id_priv, AdministradorDispositivo.activo == 1))
        for id_priv, lo_registro in [(registrador, True)] + [(i, False) for i in asignados]:
            if id_priv is None:
                continue
            identidad = repo.componer('administrador', db.get(Administrador, id_priv))
            if identidad is not None:
                administradores.append(_cuenta(identidad, registro=lo_registro))

        return {'id_pub': dispositivo.id_pub, 'nombre': dispositivo.info.nombre,
                'usuarios': usuarios, 'administradores': administradores}
