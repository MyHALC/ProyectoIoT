
from pydantic import BaseModel, JsonValue

# ============================
# MENSAJE EN FORMATO JSON
# ============================

class MensajeJson(BaseModel):
    contenido: dict[str, JsonValue]     # Debe ser un objeto JSON {}: llaves de texto y valores válidos en JSON
    