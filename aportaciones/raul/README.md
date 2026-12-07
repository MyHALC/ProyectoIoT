# Aportaciones de Raúl (Backend)

Esta carpeta organiza de forma separada las dos aportaciones de backend para la rama **`Experimental`**:

| Carpeta | Módulo | Descripción |
|---|---|---|
| `backend/` + `tests/` | **Verificación de Peticiones Frontend** (`Issue #10` / `PR #6`) | Validación criptográfica AES-256-GCM + HMAC v2, CORS y anti-replay en Redis para peticiones desde `Frontend_EquipoIoT`. |
| [`consumo_info_disp/`](./consumo_info_disp/README.md) | **Endpoint `/api/consumo_info_disp`** | Consumo de información de dispositivos IoT (última lectura e historial en MongoDB) con control de acceso por rol (`administrador` vs `usuario`) usando `usuarios_dispositivos`. |

---

## Módulo 1: Verificación Frontend (`backend/` + `tests/`)

Módulo backend para la rama **`Experimental`** (`Issue #10` / `PR #6`), encargado de validar las peticiones provenientes del repositorio `Frontend_EquipoIoT` antes de entrar a los endpoints de FastAPI.

*(La contraparte cliente vive en el repositorio separado `https://github.com/MyHALC/Frontend_EquipoIoT.git`, rama `Frontend_Raul`).*

---

### 1. Estructura en `aportaciones/raul/` (ambos módulos separados)

```text
aportaciones/raul/
├── README.md
├── backend/                                           # Módulo 1: Verificación Frontend
│   ├── requirements.txt                               # Versiones fijadas según Experimental/requirements.txt
│   ├── middleware/
│   │   └── cors_frontend.py                           # CORSMiddleware dinámico (`ORIGENES_CORS`) + registro de router
│   ├── seguridad/
│   │   └── criptografia.py                            # `LLAVE_MAESTRA` Base64 (32 bytes, sin fallback), AES-256-GCM y HMAC v2
│   ├── db/redis/
│   │   └── app_session_repository.py                  # Reutiliza `redis_client` central; sesiones hasheadas, revocación y anti-replay (`SET NX EX`)
│   ├── schemas/
│   │   └── verificacion_frontend_schema.py            # Validación Pydantic estricta (`extra="forbid"`) para `s1.<iv>.<ct>`
│   ├── controllers/
│   │   └── verificacion_frontend_controller.py        # Verificación completa + 3 filtros `Depends` reutilizables
│   └── routes/
│       └── verificacion_frontend_routes.py            # Endpoint `POST /api/verificacion-frontend/verificar`
├── tests/                                             # Pruebas del Módulo 1
│   └── test_verificacion_frontend.py                  # 7 pruebas automatizadas (incluye concurrencia de 20 hilos en Redis)
└── consumo_info_disp/                                 # Módulo 2: Endpoint de consumo de información de dispositivos (ver su README.md)
    ├── README.md
    ├── requirements.txt
    └── src/
        ├── controllers/consumo_disp_controller.py
        ├── db/mysql/usuario_dispositivo.py
        ├── routes/consumo_disp_routes.py
        └── schemas/consumo_disp_schema.py
```

---

## 2. Cumplimiento de Issue #10 y PR #6

1. **Clave maestra sin fallback determinista:** `obtener_maestra_servidor()` exige `LLAVE_MAESTRA` en Base64 estricto de 32 bytes (256 bits) desde el entorno; falla con `RuntimeError` si falta o es inválida y nunca expone la llave.
2. **Protección anti-replay atómica:** `registrar_nonce_sal()` usa `SET nonce_app:<sha256(id_ses_app:sal)> 1 EX 300 NX` una vez validado el HMAC.
3. **Sin `index.py` ni Redis duplicados:** reutiliza `db.redis.connection.redis_client` de `Experimental` y registra CORS y router sobre el `app` central de `src/index.py`.
4. **Roles, revocación y política de origen:** `tipo_app_esperado` obligatorio (`users` o `admin`), `revocar_sesion_aplicacion()` y validación obligatoria de `Origin`/`X-App-Origin` contra `origen_cors` de Redis.  
   > **Nota:** CORS protege al navegador, pero **no sustituye** autenticación, sesión activa en Redis ni autorización por rol.
5. **Contrato criptográfico canónico (`v2`):**
   - Mensaje cifrado `PL_c`: AES-256-GCM en formato `s1.<iv_b64url_12B>.<ciphertext_tag_b64url>`.
   - Cadena firmada con `HMAC-SHA256(Key_app, mensaje)`:
     ```text
     v2|<ID_ses_app>|<tipo_app>|<operacion>|<Id_c>|<PL_c>|<sal>
     ```
   - Ventana anti-replay: `300s` (`VERIFICACION_NONCE_TTL`).
   - Códigos HTTP: `200` (válido), `401` (sesión inválida/vencida/revocada, HMAC inválido, operación distinta o replay), `403` (rol u origen no autorizado), `422` (esquema inválido), `503` (Redis no disponible).

---

## 3. Cómo conectarlo en `Experimental`

1. **Dependencias:** todas las dependencias de `backend/requirements.txt` ya coinciden con el `requirements.txt` raíz de `Experimental` (no requiere paquetes nuevos).
2. **Variables en el `src/.env` local** *(nunca subir `.env` a Git)*:
   - `LLAVE_MAESTRA`: clave de 32 bytes codificada en Base64 (la misma generada por `python -m herramientas.despliegue`).
   - `ORIGENES_CORS`: orígenes autorizados separados por coma (ej. `http://127.0.0.1:5000,http://localhost:5000` o las URLs de los frontends).
     > **Importante:** si `ORIGENES_CORS` queda vacío, el navegador bloqueará las peticiones CORS.
   - Opcionales: `APP_SESSION_TTL=7200`, `VERIFICACION_NONCE_TTL=300`.
3. **Copiar los 6 módulos de `backend/` dentro de `src/`** (ninguno colisiona con archivos existentes de `Experimental`).
4. **Registrar en `src/index.py` (dentro de `Servidor.__init__`):**
   - **Reemplazar** el `self.app.add_middleware(CORSMiddleware, ...)` fijo que ya trae `Experimental/src/index.py` por `configurar_cors(self.app)` (**no duplicar** dos `CORSMiddleware`).
   - Al registrarse de forma global sobre `self.app`, **CORS aplica automáticamente a todos los endpoints** (`/api/usuarios`, `/api/administradores`, `/api/dispositivos`, `/api/sesiones`, `/api/comunicacion`, `/api/registros-iot`, `/api/instalacion`, `/api/perfil`, `/api/consumo_info_disp`, etc.) sin repetirlo en cada router.

```python
from fastapi import Depends
from middleware.cors_frontend import configurar_cors, registrar_verificacion_frontend
from controllers.verificacion_frontend_controller import (
    verificar_frontend,
    verificar_sesion_app,
    requerir_frontend_rol,
)

# Dentro de Servidor.__init__(self) en src/index.py:
# 1) Sustituir el bloque fijo self.app.add_middleware(CORSMiddleware, ...) por:
configurar_cors(self.app)

# 2) Registrar el endpoint de verificación:
registrar_verificacion_frontend(self.app)

# 3) (Opcional) Proteger routers específicos con los filtros Depends:
self.app.include_router(
    administradores_routes.router,
    prefix="/api/administradores",
    tags=["administradores"],
    dependencies=[Depends(requerir_frontend_rol("admin", con_paquete=False))],
)
self.app.include_router(
    usuarios_routes.router,
    prefix="/api/usuarios",
    tags=["usuarios"],
    dependencies=[Depends(verificar_sesion_app)],
)
```

---

## 4. Ejecutar pruebas

```bash
python -m unittest discover -s aportaciones/raul/tests -v
```
