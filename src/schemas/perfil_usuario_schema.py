import base64
from pydantic import Field, field_validator
from schemas.cifrado_schema import PeticionCifrada


class PeticionFotoCifrada(PeticionCifrada):
    # La imagen va en Base64; su SHA-256 va dentro de los datos cifrados.
    contenido: bytes = Field(min_length=1, max_length=2 * 1024 * 1024)

    @field_validator('contenido', mode='before')
    @classmethod
    def leer_base64(cls, valor):
        return base64.b64decode(valor, validate=True) if isinstance(valor, str) else valor
