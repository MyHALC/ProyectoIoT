from sqlalchemy import ForeignKey, String
from sqlalchemy.dialects.mysql import INTEGER
from sqlalchemy.orm import Mapped, mapped_column

from db.mysql.base import Base


class AplicacionInfo(Base):
    __tablename__ = "aplicaciones_info"

    id_priv: Mapped[int] = mapped_column(
        INTEGER(unsigned=True),
        ForeignKey(
            "aplicaciones.id_priv",
            ondelete="CASCADE"
        ),
        primary_key=True,
        autoincrement=False
    )

    nombre: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )

    tipo_app: Mapped[str] = mapped_column(
        String(20),
        nullable=False
    )

    origen_cors: Mapped[str | None] = mapped_column(
        String(150),
        unique=True,
        nullable=True
    )
