from sqlalchemy import (
    Column,
    String,
    ForeignKey
)

from sqlalchemy.orm import relationship
from sqlalchemy.dialects.mysql import INTEGER

from db.mysql.base import Base


class AplicacionInfo(Base):

    __tablename__ = "aplicaciones_info"

    id_priv = Column(
        INTEGER(unsigned=True),
        ForeignKey(
            "aplicaciones.id_priv",
            ondelete="CASCADE"
        ),
        primary_key=True
    )

    nombre = Column(
        String(50),
        nullable=False
    )

    tipo_app = Column(
        String(20),
        nullable=False
    )

    origen_cors = Column(
        String(150),
        nullable=True,
        unique=True
    )

    aplicacion = relationship(
        "Aplicacion",
        back_populates="info"
    )