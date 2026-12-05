from sqlalchemy import (
    Column,
    ForeignKey,
    DateTime,
    UniqueConstraint,
    text
)

from sqlalchemy.orm import relationship
from sqlalchemy.dialects.mysql import INTEGER

from db.mysql.base import Base


class AplicacionRegistrada(Base):

    __tablename__ = "aplicaciones_registradas"

    id_priv_admin = Column(
        INTEGER(unsigned=True),
        ForeignKey(
            "administradores.id_priv",
            ondelete="RESTRICT"
        ),
        primary_key=True
    )

    id_priv_aplicacion = Column(
        INTEGER(unsigned=True),
        ForeignKey(
            "aplicaciones.id_priv",
            ondelete="CASCADE"
        ),
        primary_key=True
    )

    fecha_registro = Column(
        DateTime,
        nullable=True,
        server_default=text("CURRENT_TIMESTAMP")
    )

    __table_args__ = (
        UniqueConstraint(
            "id_priv_aplicacion",
            name="id_priv_aplicacion"
        ),
    )

    aplicacion = relationship(
        "Aplicacion",
        back_populates="registro"
    )

    administrador = relationship(
        "Administrador"
    )