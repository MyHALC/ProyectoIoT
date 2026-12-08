# Cambios hechos al backend para integrar el frontend

Base: `ProyectoIoT-Experimental` (backend general del equipo), sin cambios en la base de
datos (`src/iot2.sql` es el mismo), en la autenticación ni en el protocolo cifrado.

## Único archivo modificado: `src/routes/usuarios_routes.py`

Se agregaron, al final del archivo, tres rutas propias para acciones cifradas que **ya
existían** y que el frontend consumía por `POST /api/comunicacion/`. No se agregó lógica:
cada ruta llama a `SesionesController().procesar_peticion(...)` con la acción fija, igual que
`/api/administradores/listar_administradores` y las demás rutas de grupo.

| Ruta nueva | Acción cifrada (ya existente) | Qué hace |
| --- | --- | --- |
| `POST /api/usuarios/listar_usuarios` | `usuarios` | Lista los usuarios (solo administradores) |
| `POST /api/usuarios/alta/` | `registrar_usuario` | Alta de un usuario por un administrador autenticado |
| `PATCH /api/usuarios/{id_pub}/activo` | `estado_usuario` | Activa o desactiva un usuario; `datos.id_pub` debe coincidir con la ruta |

Los permisos no cambian: los siguen aplicando esas acciones en `SesionesController`.

**Por qué `/alta/` y no `/registro/`:** `POST /api/usuarios/registro/` ya existe y recibe los
datos **sin cifrar y sin sesión** (registro abierto), sin dejar registrado qué administrador
creó la cuenta. La alta que hace un administrador desde el panel debe ir cifrada y con su
sesión, como la acción `registrar_usuario`.

## Lo que sigue pendiente en el backend

- No hay endpoint para **asignar dispositivos a usuarios** (tabla `usuarios_dispositivos`).
  Sin él, el monitoreo y las mediciones de un usuario salen vacíos.
- En las mediciones (`/api/registros-iot/historial`, `/resumen`, `/alertas`, `/consumo`) un
  administrador solo puede consultar los dispositivos que él registró.
- `dispositivos` (listado completo, cifrado) y `obtener_foto` siguen sin ruta propia; se
  usan por `/api/comunicacion/`.
