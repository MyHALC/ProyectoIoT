from sqlalchemy import ForeignKey, String
from sqlalchemy.dialects.mysql import INTEGER
from sqlalchemy.orm import Mapped, mapped_column

from db.mysql.base import Base


class AplicacionSeguridad(Base):
    __tablename__ = "aplicaciones_seguridad"

    id_priv: Mapped[int] = mapped_column(
        INTEGER(unsigned=True),
        ForeignKey(
            "aplicaciones.id_priv",
            ondelete="CASCADE"
        ),
        primary_key=True,
        autoincrement=False
    )

    # En la tabla es NOT NULL: '' significa "todavía sin llave" (o revocada).
    llave_hmac_cifrada: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        default=""
    )
