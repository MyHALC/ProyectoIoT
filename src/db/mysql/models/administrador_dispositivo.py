"""Asignación de un dispositivo a un administrador distinto del que lo registró.

Misma forma que usuarios_dispositivos. No se usa dispositivos_registrados para esto porque el
administrador que registró el dispositivo forma parte del sello de su llave (seguridad/sello.py):
una segunda fila ahí podría cambiar el registrado_por leído y dejar al dispositivo sin confianza.
"""
from datetime import datetime

from sqlalchemy import ForeignKey, text
from sqlalchemy.dialects.mysql import INTEGER, TIMESTAMP, TINYINT
from sqlalchemy.orm import Mapped, mapped_column

from db.mysql.base import Base


class AdministradorDispositivo(Base):
    __tablename__ = "administradores_dispositivos"

    id_priv_admin: Mapped[int] = mapped_column(
        INTEGER(unsigned=True),
        ForeignKey("administradores.id_priv", ondelete="CASCADE"),
        primary_key=True,
        autoincrement=False,
    )

    id_priv_dispositivo: Mapped[int] = mapped_column(
        INTEGER(unsigned=True),
        ForeignKey("dispositivos.id_priv", ondelete="CASCADE"),
        primary_key=True,
        autoincrement=False,
    )

    fecha_asignacion: Mapped[datetime | None] = mapped_column(
        TIMESTAMP,
        nullable=True,
        server_default=text("CURRENT_TIMESTAMP"),
    )

    activo: Mapped[int] = mapped_column(
        TINYINT(1),
        nullable=False,
        server_default=text("1"),
    )
