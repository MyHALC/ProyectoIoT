from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    FetchedValue,
    text
)

from sqlalchemy.dialects.mysql import (
    INTEGER,
    TINYINT,
    TIMESTAMP
)

from sqlalchemy.orm import (
    Mapped,
    mapped_column
)

from db.mysql.base import Base


class Instalacion(Base):

    __tablename__ = "instalacion"

    __table_args__ = (
        CheckConstraint(
            "id_install = 1",
            name="chk_instalacion_fila_unica"
        ),

        CheckConstraint(
            "instalacion_asegurada IN (0, 1)",
            name="chk_instalacion_asegurada"
        )
    )

    # ============================
    # IDENTIFICADOR ÚNICO
    # ============================

    id_install: Mapped[int] = mapped_column(
        TINYINT(unsigned=True),
        primary_key=True,
        default=1,
        server_default=text("1"),
        autoincrement=False
    )

    # ============================
    # INSTALACIÓN ASEGURADA
    # ============================

    instalacion_asegurada: Mapped[int] = mapped_column(
        TINYINT(1),
        nullable=False,
        default=0,
        server_default=text("0")
    )

    # ============================
    # ADMINISTRADOR MASTER
    # ============================

    id_priv_admin_master: Mapped[int] = mapped_column(
        INTEGER(unsigned=True),
        ForeignKey(
            "administradores.id_priv",
            name="fk_instalacion_admin_master",
            ondelete="RESTRICT"
        ),
        nullable=False
    )

    # ============================
    # FECHA DE ACTUALIZACIÓN
    # ============================

    fecha_actualizacion: Mapped[datetime | None] = mapped_column(
        TIMESTAMP,
        nullable=True,
        server_default=text(
            "CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP"
        ),
        server_onupdate=FetchedValue()
    )