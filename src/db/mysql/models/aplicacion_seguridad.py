from sqlalchemy import (
    Column,
    String,
    ForeignKey
)

from sqlalchemy.orm import relationship
from sqlalchemy.dialects.mysql import INTEGER

from db.mysql.base import Base


class AplicacionSeguridad(Base):

    __tablename__ = "aplicaciones_seguridad"

    id_priv = Column(
        INTEGER(unsigned=True),
        ForeignKey(
            "aplicaciones.id_priv",
            ondelete="CASCADE"
        ),
        primary_key=True
    )

    llave_hmac_cifrada = Column(
        String(255),
        nullable=False
    )

    aplicacion = relationship(
        "Aplicacion",
        back_populates="seguridad"
    )