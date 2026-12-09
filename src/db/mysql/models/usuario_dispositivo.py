from datetime import datetime

from sqlalchemy import ForeignKey, text
from sqlalchemy.dialects.mysql import INTEGER, TIMESTAMP, TINYINT
from sqlalchemy.orm import Mapped, mapped_column

from db.mysql.base import Base


class UsuarioDispositivo(Base):
    __tablename__ = "usuarios_dispositivos"

    id_priv_usuario: Mapped[int] = mapped_column(
        INTEGER(unsigned=True),
        ForeignKey("usuarios.id_priv", ondelete="CASCADE"),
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
