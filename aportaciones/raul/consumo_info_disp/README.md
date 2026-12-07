# Endpoint `/api/consumo_info_disp` — Guía de Integración

Módulo FastAPI para el **Consumo de Información de Dispositivos IoT** (lecturas almacenadas en la colección Time Series `registros_iot` de MongoDB), diseñado bajo el protocolo cifrado `POST` de la rama **`Experimental`**.

---

## 1. ¿Qué hace este endpoint?

- **Administradores (`administrador`):** consultan **todos** los dispositivos registrados en el sistema, o uno específico pasando `id_pub_dispositivo`.
- **Usuarios (`usuario`):** consultan **únicamente** los dispositivos que tengan asignados y activos en la tabla puente `usuarios_dispositivos` (`activo = 1`). Si intentan consultar un sensor ajeno, sin asignar o desactivado (`activo = 0`), reciben **`HTTP 403`**.
- **Privacidad:** nunca expone `id_priv` ni `id_priv_dispositivo`; únicamente devuelve `id_pub_dispositivo`.

---

## 2. Estructura de la carpeta y dónde copiar cada archivo

La carpeta trae la misma estructura del repositorio (`README.md` y `requirements.txt` afuera, y el código dentro de `src/`), por lo que basta con combinar `src/` con `ProyectoIoT/src/`:

```text
Consumo_Info_Disp/
├── README.md
├── requirements.txt
└── src/
    ├── controllers/
    │   └── consumo_disp_controller.py
    ├── db/
    │   └── mysql/
    │       └── usuario_dispositivo.py
    ├── routes/
    │   └── consumo_disp_routes.py
    └── schemas/
        └── consumo_disp_schema.py
```

| Archivo en esta entrega | Ruta exacta donde queda en el proyecto | Función |
|---|---|---|
| `src/db/mysql/usuario_dispositivo.py` | `ProyectoIoT/src/db/mysql/usuario_dispositivo.py` | Modelo SQLAlchemy `UsuarioDispositivo` para la tabla `usuarios_dispositivos`. |
| `src/schemas/consumo_disp_schema.py` | `ProyectoIoT/src/schemas/consumo_disp_schema.py` | Validación Pydantic de filtros de entrada y esquema de salida sin `id_priv`. |
| `src/controllers/consumo_disp_controller.py` | `ProyectoIoT/src/controllers/consumo_disp_controller.py` | Permisos por rol en MariaDB y consulta de última lectura o historial en MongoDB. |
| `src/routes/consumo_disp_routes.py` | `ProyectoIoT/src/routes/consumo_disp_routes.py` | Router `POST /` con `PeticionCifrada` conectado a `SesionesController`. |

---

## 3. Paso a paso para conectarlo en `ProyectoIoT/src/`

### Paso 1 — Verificar la base de datos (`MariaDB` y `MongoDB`)
- Asegúrate de tener cargado en MariaDB el **`iot2.sql` actualizado** que incluye la tabla `usuarios_dispositivos`.
- Asegúrate de tener creada la colección Time Series `registros_iot` en MongoDB (`python -m herramientas.mantenimiento preparar-mongo` desde `src/`).

---

### Paso 2 — Registrar el router en `ProyectoIoT/src/index.py`

1. En los imports de `routes` arriba en `src/index.py`, importa `consumo_disp_routes`:
   ```python
   from routes import instalacion_routes, perfil_routes, consumo_disp_routes
   ```

2. En `Servidor.__init__`, agrega `('consumo_info_disp', consumo_disp_routes.router)` a la tupla de rutas:
   ```python
   for prefijo, router in (
       ...,
       ('instalacion', instalacion_routes.router),
       ('perfil', perfil_routes.router),
       ('consumo_info_disp', consumo_disp_routes.router),
   ):
       self.app.include_router(router, prefix='/api/' + prefijo, tags=[prefijo])
   ```

---

### Paso 3 — Registrar la acción `'consumo_info_disp'` en la sesión cifrada

#### 3.1 En `ProyectoIoT/src/schemas/sesion_schema.py`
Dentro de `class PeticionSesion(BaseModel)`, agrega `'consumo_info_disp'` al `Literal` del campo `accion`:

```python
accion: Literal[
    'perfil', 'usuarios', 'eco', 'salir', 'sesion_actual',
    ...,
    'consumo_info_disp',
]
```

#### 3.2 En `ProyectoIoT/src/controllers/sesiones_controller.py`
Dentro del método `_ejecutar_accion(self, peticion, entidad, db, sesion)`, agrega este bloque **antes** del filtro exclusivo de administrador (`if entidad.tipo != 'administrador':`), para que puedan usarlo tanto `usuario` como `administrador`:

```python
if accion == 'consumo_info_disp' and entidad.tipo in ('usuario', 'administrador'):
    from .consumo_disp_controller import ConsumoDispController
    return True, ConsumoDispController().consumir_desde_entidad(datos, entidad, db)
```

---

## 4. Cómo consumir el endpoint (`POST /api/consumo_info_disp/`)

Se envía un paquete `PeticionCifrada` (`{id_sesion, pl_c, iv}`) con la acción **`'consumo_info_disp'`** y el objeto `datos` con cualquiera de estos filtros opcionales:

| Campo en `datos` | Tipo | Valor por defecto | Descripción |
|---|---|---|---|
| `id_pub_dispositivo` | `int` | `None` | Filtra un dispositivo específico por su ID público. Si se omite, trae todos los permitidos para ese rol. |
| `solo_ultimo` | `bool` | `true` | `true`: devuelve solo la lectura más reciente de cada dispositivo. `false`: devuelve el historial cronológico. |
| `desde` | `str` ISO con zona horaria | `None` | Límite inferior (`>=`) para historial (`solo_ultimo=false`), ej. `"2026-12-06T00:00:00Z"`. |
| `hasta` | `str` ISO con zona horaria | `None` | Límite superior (`<`) para historial (`solo_ultimo=false`), ej. `"2026-12-06T23:59:59Z"`. |
| `limite` | `int` (`1` a `100`) | `20` | Cantidad máxima de lecturas a devolver. |
| `desplazamiento` | `int` (`0` a `10000`) | `0` | Paginación (cantidad de lecturas a saltar). |

---

## 5. Formato del resultado descifrado y códigos HTTP

```json
{
  "rol": "usuario",
  "total": 1,
  "datos": [
    {
      "id_registro": "67a1f0c8e4b0...",
      "id_pub_dispositivo": 50001,
      "nombre": "Sensor Sala",
      "tipo_disp": "temperatura",
      "activo": true,
      "fecha_generacion": "2026-12-06T20:41:21Z",
      "fecha_recepcion": "2026-12-06T20:41:22Z",
      "payload": {
        "temperatura": 27.8,
        "unidad": "C"
      }
    }
  ]
}
```

| Código HTTP | Cuándo se devuelve |
|---|---|
| `200` | Consulta exitosa (devuelve paquete cifrado con `ok: true` y `resultado`). |
| `401` | Sesión inexistente/vencida o paquete cifrado inválido. |
| `403` | Cuenta desactivada o el usuario solicitó un dispositivo ajeno / con asignación inactiva (`usuarios_dispositivos.activo = 0`). |
| `404` | El `id_pub_dispositivo` solicitado no existe en MariaDB. |
| `409` | Contador de petición ya utilizado (anti-replay). |
| `422` | Parámetros de consulta fuera de rango, fechas sin zona horaria, `desde >= hasta` o campos extra. |
| `503` | Redis, MariaDB o MongoDB no están disponibles. |
