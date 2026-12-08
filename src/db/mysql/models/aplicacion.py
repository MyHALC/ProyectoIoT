from sqlalchemy import Column, SmallInteger
from sqlalchemy.orm import relationship
from sqlalchemy.dialects.mysql import INTEGER

from db.mysql.base import Base


class Aplicacion(Base):

    __tablename__ = "aplicaciones"

    id_priv = Column(
        INTEGER(unsigned=True),
        primary_key=True,
        autoincrement=True
    )

    id_pub = Column(
        INTEGER(unsigned=True),
        nullable=False,
        unique=True
    )

    activo = Column(
        SmallInteger,
        nullable=False,
        default=1,
        server_default="1"
    )

    info = relationship(
        "AplicacionInfo",
        back_populates="aplicacion",
        uselist=False,
        cascade="all, delete-orphan"
    )

    seguridad = relationship(
        "AplicacionSeguridad",
        back_populates="aplicacion",
        uselist=False,
        cascade="all, delete-orphan"
    )

    registro = relationship(
        "AplicacionRegistrada",
        back_populates="aplicacion",
        uselist=False,
        cascade="all, delete-orphan"
    )