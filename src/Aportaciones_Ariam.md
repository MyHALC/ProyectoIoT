# Raíz de confianza, contraseña provisional y registro de entidades

Aportación de Ariam al backend IoT: alta de entidades con identificadores emitidos por la raíz de confianza (RoT), contraseña provisional con cambio obligatorio, sello de datos y endpoints de registro separados por entidad. Solo backend.

## Qué hace

- **Registro por entidad.** Cuatro entidades: usuarios, administradores, dispositivos y aplicaciones. Una aplicación se trata como un dispositivo dentro de la RoT.
- **Ids emitidos por la RoT.** Quien registra solo declara sus datos. Los ids privado y público, `activo`, `contra_cambiada` y `es_master` los decide el servidor; nunca se aceptan de la petición.
- **Llave de identidad sellada.** Al registrar, la RoT crea una llave y la cifra con `LLAVE_MAESTRA` (AES-GCM), ligada a un sello SHA-256 de los datos de alta. Si alguien cambia un dato sellado directo en MariaDB, la llave deja de abrir y la entidad pierde la confianza.
- **Contraseña provisional.** Para usuarios y administradores: 14 caracteres aleatorios, solo se guarda su hash Argon2id y nunca aparece en la respuesta. Se envía por correo.
- **Cambio obligatorio.** Mientras `contra_cambiada = 0` la sesión solo puede cambiar la contraseña, ver el perfil o salir. Al cambiarla, la sesión se cierra y se inicia de nuevo con la definitiva.
- **Re-sellado.** Todo cambio a un dato sellado abre la llave con el estado anterior, cambia el dato y vuelve a sellar la misma llave en una sola transacción.
- **Despliegue del máster.** El máster se emite con `es_master = 1` dentro del sello. Al reemplazarlo se re-sellan los dispositivos y aplicaciones que él registró.

## Endpoints de registro

`POST /api/admin/registro/{entidad}`

| Endpoint | Quién puede usarlo |
|---|---|
| `/api/admin/registro/usuario` | cualquier administrador activo |
| `/api/admin/registro/administrador` | solo el administrador máster |
| `/api/admin/registro/dispositivo` | cualquier administrador activo |
| `/api/admin/registro/aplicacion` | solo el administrador máster |

- El primer segmento (`admin`) es fijo: indica quién registra. La identidad sale de la **sesión cifrada**, no de la URL.
- El máster usa los mismos endpoints. No tiene rutas propias; `validar_master()` lo comprueba en el servidor.
- Cada endpoint solo acepta su acción. No se puede registrar por el endpoint genérico `/api/comunicacion/`.
- Se retiraron las rutas de registro anteriores, incluida la pública de usuarios, que saltaba la RoT.
- Las rutas de registro comparten el límite de 30 POST por minuto por IP.

Campos que declara quien registra:

| Entidad | Campos |
|---|---|
| usuario / administrador | `nombre`, `apellido`, `correo`, `usuario` |
| dispositivo | `nombre`, `tipo_disp` |
| aplicacion | `nombre`, `tipo_app`, `origen_cors` (opcional) |

## Dónde está cada cosa (dentro de `src/`)

Archivos nuevos:

| Archivo | Función |
|---|---|
| `seguridad/emision.py` | Emite ids y estado inicial (`Emision`) |
| `seguridad/sello.py` | Datos sellados y su resumen SHA-256 |
| `seguridad/provisional.py` | Generador de la contraseña provisional |
| `controllers/registro_controller.py` | Orquesta el alta (`RegistroEntidades.persona / dispositivo / aplicacion`) |
| `controllers/contrasenas_controller.py` | Cambio de contraseña con re-sellado |
| `routes/registro_routes.py` | Los cuatro endpoints de registro |
| `utils/correo.py` | Punto donde se conecta el correo (ver abajo) |

Archivos modificados: `seguridad/cifrado.py` y `confianza.py`, `db/mysql/repositorio.py`, `schemas/identidad.py` y `sesion_schema.py`, `controllers/sesiones_controller.py`, `administradores_controller.py`, `usuarios_controller.py`, `dispositivos_controller.py`, `aplicaciones_controller.py`, las rutas de esas entidades, `index.py`, `integracion.py` y `herramientas/` (`despliegue.py`, `comun.py`, `cuentas.py`).

El esquema de la base de datos **no se modificó**.

## Correo pendiente

`utils/correo.py` solo define `CorreoError` y un `enviar_contrasena_provisional(correo, nombre, provisional)` que **siempre falla**. Mientras no se sustituya por el módulo real, registrar usuarios o administradores responde `502` y no se crea la cuenta (dispositivos y aplicaciones no usan correo). Se llama justo antes del commit: si el envío falla, todo se deshace.


