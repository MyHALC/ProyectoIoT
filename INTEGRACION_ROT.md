# Integración: raíz de confianza (RoT) en el alta de entidades y cambio de contraseña

## 1. Qué se agregó

1. **Emisión de identidad.** Quien registra solo declara sus datos (nombre, apellido, correo y usuario opcional; o nombre y tipo del
   dispositivo). Todo lo demás lo llena un proceso de la RoT (`seguridad/emision.py`) y nunca se acepta de la petición:
   `id_priv`, `id_pub`, `usuario` por omisión, `activo=0`, `contra_cambiada=0`, `es_master=0` (solo el despliegue emite `es_master=1`).
2. **Sello de datos.** La llave de identidad se cifra con LLAVE_MAESTRA (AES-GCM) y el contexto autenticado incluye un SHA-256 de los
   datos de alta (`seguridad/sello.py`):
   - usuario y administrador: ids, usuario, correo, nombre, apellido, hash de la contraseña, `contra_cambiada`; administrador además `es_master`
   - dispositivo: ids, nombre, tipo y el administrador que lo registró (`dispositivos_registrados`)

   El resumen se recalcula con los datos de MariaDB cada vez que se abre la llave (reto, login y cada petición). Si alguien cambia un dato
   directo en la base, AES-GCM falla, la cuenta recibe 401 y la bitácora registra `identidad_no_verificable`.
   Al dar de alta se abre la llave del administrador responsable, así la confianza baja por la jerarquía: LLAVE_MAESTRA → máster → administradores → usuarios y dispositivos.
3. **Contraseña provisional por correo.** El servidor la genera (14 caracteres, `secrets`), guarda solo su hash Argon2id y la envía por correo
   **justo antes del commit**: si el correo falla, todo se deshace (sin fila, sin llave). La respuesta de la API nunca la incluye.
4. **Sesión limitada y cambio obligatorio.** Mientras `contra_cambiada = 0` la sesión solo permite `contrasena_inicial`, `salir`, `perfil` y
   `sesion_actual`. Se decide en cada petición con el valor de MariaDB (no con Redis). Al cambiar la contraseña la sesión se cierra.
5. **Cambio de contraseña para usuarios y administradores**, con re-sello de la misma llave (misma transacción).
6. **Endpoint de registro de usuarios** (`registrar_usuario`), igual que administradores y dispositivos.

Todo cambio a un dato sellado debe: abrir la llave (`Confianza.llave`), cambiar el dato, `Confianza(db).resellar(entidad, llave)` y commit.
Ya lo hacen `ContrasenasController.cambiar` y `AdministradoresController.actualizar_perfil`. Un `UPDATE` manual en SQL de un campo sellado deja la cuenta inutilizable (es lo buscado).

## 2. Archivos (carpeta `src/`)
Nuevos
| Archivo | Para qué |
|---|---|
| `seguridad/sello.py` | campos sellados y SHA-256 |
| `seguridad/emision.py` | emisión de los campos no declarados (ids, usuario, activo, contra_cambiada, es_master) |
| `seguridad/provisional.py` | generador de contraseña provisional |
| `controllers/registro_controller.py` | orquesta el alta de personas y dispositivos |
| `controllers/contrasenas_controller.py` | cambio de contraseña (usuarios y administradores) con re-sello |
| `utils/email.py` | correo (SMTP o archivo de pruebas); credenciales solo desde `.env` |
| `pruebas/prueba_integracion_rot.py` | prueba de extremo a extremo (ver sección 5) |
| `pruebas/cliente_iot/` | cliente mínimo de prueba (copia del protocolo del cliente) para probar sin frontend |

Modificados
| Archivo | Cambio |
|---|---|
| `seguridad/cifrado.py` | `contexto_identidad` v2: incluye el resumen del sello |
| `seguridad/confianza.py` | `llave` audita `identidad_no_verificable`; nuevo `resellar`; `establecer(..., antes_de_confirmar=)` ejecuta una función justo antes del commit |
| `db/mysql/repositorio.py` | `Identidad.registrado_por`; `crear_persona(..., emitidos)` y `crear_dispositivo(..., emitidos)` solo insertan lo emitido |
| `schemas/identidad.py` | `RegistroPersona` ya no trae contraseña; `RegistroMaster` (con contraseña) solo para el despliegue |
| `schemas/sesion_schema.py` | acción `registrar_usuario` |
| `controllers/sesiones_controller.py` | guarda de sesión limitada; `contrasena_inicial`/`cambiar_contrasena` también para usuarios; cierra la sesión al cambiar; acción `registrar_usuario` |
| `controllers/identidad_controller.py` | `registrar` (usuarios y administradores) delega en `RegistroEntidades`; `usuarios_controller` y `administradores_controller.registrar` ya lo llamaban, no se tocó `usuarios_controller.py` |
| `controllers/dispositivos_controller.py` | `registrar` delega en `RegistroEntidades.dispositivo` |
| `controllers/administradores_controller.py` | `cambiar_contrasena` (la definición vigente, la última de la clase) delega en `ContrasenasController`; `actualizar_perfil` abre la llave antes, vuelve a sellar y responde 401 si la identidad no se puede verificar |
| `routes/usuarios_routes.py` | `/registro/` ahora es cifrado con sesión de administrador; nuevas `/cambiar-contrasena` y `/perfil/contrasena` |
| `herramientas/despliegue.py`, `comun.py`, `cuentas.py` | el máster se emite con `es_master=1` dentro del sello; `cuentas.py` ya no pide contraseña (llega por correo) |
| `.env.example` (raíz) | variables de correo |

No se tocaron `usuarios_controller.py`, los modelos, `index.py`, `integracion.py` ni los demás archivos de JoyAn. Los `crear_usuario`/`crear_administrador`/`registrar_dispositivo` heredados (rutas con cookie) siguen en el código sin cambios.

## 3. Cambios de contrato que debe conocer el frontend
- `POST /api/usuarios/registro/` **ya no es público**: recibe un paquete cifrado de una sesión de administrador (acción `registrar_usuario`) con `{nombre, apellido, correo, usuario?}`. Sin campo `contrasena`.
- Las respuestas de registro no traen contraseña; llega al correo. Campos extra (`es_master`, `id_priv`, `contrasena`, …) se rechazan.
- Con contraseña provisional la sesión está limitada (ver 1.4) y se cierra al cambiarla: hay que iniciar sesión otra vez con la nueva (constante `ACCIONES_QUE_CIERRAN` en `sesiones_controller.py` para ajustarlo).
- El máster del despliegue conserva `contra_cambiada = 0` (como ya estaba): su primer inicio también exige `contrasena_inicial`.
- Cuentas creadas antes de este cambio **no abren su llave** (el contexto cifrado cambió): usar una base nueva, o volver a vincularlas con `herramientas/confianza.py`.

## 4. Cómo correrlo
1. Dependencias: `pip install -r requirements.txt`. MariaDB con `src/iot2.sql`, Redis (db 0), `.env` en la **raíz** (copia de `.env.example`, con DB_USER/DB_PASSWORD) y despliegue (`python -m herramientas.despliegue` desde `src`, como ya lo hacían).
2. Correo en `.env` (raíz):
   ```
   CORREO_MODO=smtp            # archivo = no envía; escribe logs/correos_prueba.jsonl (pruebas)
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=465
   SMTP_USER=cuenta@gmail.com
   SMTP_PASSWORD=contraseña-de-aplicación
   ```
   Si faltan usuario o contraseña, el alta falla y no se crea la cuenta.
3. `python index.py` (en `src`). El frontend lo adapta el equipo según la sección 3.
4. Prueba: con una base nueva y el máster `master@correo.com` / `ClaveMaster#2026` (despliegue), `CORREO_MODO=archivo` y desde `src`: `python pruebas/prueba_integracion_rot.py`. Reinicia uvicorn por su cuenta; no dejes otro servidor corriendo. Las llaves del cliente se guardan en `frontend/privado_iot2` (ignorada por git).

## 5. Qué se probó (terminal, MariaDB 10.11 y Redis 7 reales, 97 comprobaciones)
Master con sesión limitada y cambio obligatorio; registro de usuario, administrador y dispositivo; campos no declarados rechazados;
correo duplicado; provisional recibida por correo; cambio inicial y posterior; solo el master registra administradores; fallo de correo
con rollback completo (sin filas ni llave huérfana); 20 ataques directos en SQL (correo, usuario, nombre, apellido, hash, `contra_cambiada`,
`es_master` + `instalacion`, nombre y administrador de un dispositivo) rechazados, también con sesión abierta, y todo vuelve a funcionar al restaurar; `actualizar_perfil` re-sella;
listados, `estado_administrador` y `salir` siguen funcionando; modo HMAC con un login y un registro.
Se repitió completa sobre la estructura nueva de JoyAn (97 de 97).
**No probado:** Docker, MongoDB (la auditoría usa su respaldo en archivo), un envío real por SMTP/Gmail, el frontend y un navegador.

## 6. Límites
El sello no protege contra quien tenga LLAVE_MAESTRA ni contra restaurar una copia antigua pero válida de la base. `activo` y `fecha_registro`
no están sellados. El administrador que registró a un usuario o administrador solo queda en la bitácora (la base no tiene dónde guardarlo).
