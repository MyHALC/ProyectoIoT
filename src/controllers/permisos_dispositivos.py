"""Qué dispositivos administra un administrador.

Un administrador administra un dispositivo si:
  - lo registró (dispositivos_registrados), o
  - se lo asignaron y la asignación está activa (administradores_dispositivos).
El máster administra todos; cada controlador conserva su propia regla para el máster.
Antes cada controlador consultaba solo dispositivos_registrados; ahora todos usan estas funciones.
"""
from sqlalchemy import or_, select

from db.mysql.models import AdministradorDispositivo, DispositivoRegistrado


def administra(db, admin, id_priv_dispositivo):
    """True si el administrador registró el dispositivo o lo tiene asignado (activo)."""
    if db.get(DispositivoRegistrado, (admin.id_priv, id_priv_dispositivo)) is not None:
        return True
    asignacion = db.get(AdministradorDispositivo, (admin.id_priv, id_priv_dispositivo))
    return asignacion is not None and bool(asignacion.activo)


def _registrados(admin_id_priv):
    return select(DispositivoRegistrado.id_priv_dispositivo).where(
        DispositivoRegistrado.id_priv_admin == admin_id_priv)


def _asignados(admin_id_priv):
    return select(AdministradorDispositivo.id_priv_dispositivo).where(
        AdministradorDispositivo.id_priv_admin == admin_id_priv, AdministradorDispositivo.activo == 1)


def ids_administrados(db, admin_id_priv):
    """Conjunto de id_priv de los dispositivos que administra ese administrador."""
    return set(db.scalars(_registrados(admin_id_priv))) | set(db.scalars(_asignados(admin_id_priv)))


def filtro_administrados(columna_id_priv, admin_id_priv):
    """Condición WHERE: el dispositivo está registrado por el administrador o asignado a él."""
    return or_(columna_id_priv.in_(_registrados(admin_id_priv)), columna_id_priv.in_(_asignados(admin_id_priv)))
