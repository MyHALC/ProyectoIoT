from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator

# ============================
# MENSAJE EN FORMATO JSON
# ============================

class MensajeJson(BaseModel):
    contenido: dict[str, JsonValue]     # Debe ser un objeto JSON {}: llaves de texto y valores válidos en JSON


# ============================
# CÓDIGO DE LA APLICACIÓN (AAD DEL LOGIN)
# ============================

class CodigoAplicacion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id_app: str = Field(..., min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$") # Mismas reglas que PeticionLoginFrontend en cifrado_schema.py
    @field_validator("id_app", mode="after")       # Después de validar el texto (longitud y caracteres)
    @classmethod
    def convertir_bytes(cls, valor):                # Lo entrega en bytes, que es como lo recibe AES-GCM
        return valor.encode("ascii")