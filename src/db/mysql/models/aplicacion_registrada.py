from datetime import datetime

from sqlalchemy import ForeignKey, text
from sqlalchemy.dialects.mysql import INTEGER, TIMESTAMP
from sqlalchemy.orm import Mapped, mapped_column

from db.mysql.base import Base


class AplicacionRegistrada(Base):
    __tablename__ = "aplicaciones_registradas"

    id_priv_admin: Mapped[int] = mapped_column(
        INTEGER(unsigned=True),
        ForeignKey(
            "administradores.id_priv",
            ondelete="RESTRICT"
        ),
        primary_key=True,
        autoincrement=False
    )

    id_priv_aplicacion: Mapped[int] = mapped_column(
        INTEGER(unsigned=True),
        ForeignKey(
            "aplicaciones.id_priv",
            ondelete="CASCADE"
        ),
        primary_key=True,
        unique=True,
        autoincrement=False
    )

    fecha_registro: Mapped[datetime | None] = mapped_column(
        TIMESTAMP,
        nullable=True,
        server_default=text("CURRENT_TIMESTAMP")
    )
