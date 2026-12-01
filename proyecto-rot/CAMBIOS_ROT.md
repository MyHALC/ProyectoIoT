# (Cambios Ariam) Raíz de confianza: contraseña provisional cambio obligatorio y sello de datos

Rama con la parte de **raíz de confianza (RoT) aplicada al alta de entidades** y al **cambio de contraseña**.
Se apoya en la RoT del otro equipo (LLAVE_MAESTRA, llave de identidad por entidad, reto criptográfico, sesiones en Redis) y no cambia
el mecanismo de sesiones ni los modelos de Redis.

## 1. Qué hace

1. **Contraseña provisional.** Al registrar un usuario o administrador ya no se escribe contraseña: el servidor genera una
   (`secrets`, 14 caracteres), guarda su hash Argon2id con `contra_cambiada = 0` y la muestra **una sola vez**.
2. **Cambio obligatorio.** Con `contra_cambiada = 0` la sesión es limitada: solo permite `cambiar_contrasena`, `salir`, `perfil`
   y `sesion_actual`. La restricción se decide en cada petición con el valor de MariaDB, no con la sesión de Redis.
   Al cambiar la contraseña se cierra la sesión y se entra de nuevo con la nueva.
3. **Sello de datos (RoT).** La llave de identidad se cifra con LLAVE_MAESTRA usando AES-GCM, y el **contexto autenticado (AAD)** incluye un
   SHA-256 de los datos de alta de la entidad:
   - usuario y administrador: id, usuario, correo, nombre, apellido, hash de la contraseña, `contra_cambiada`; administrador además `es_master`
   - dispositivo: id, nombre, tipo y el administrador que lo registró

   El resumen se recalcula con los datos actuales de MariaDB cada vez que se abre la llave (reto, login y cada petición).
   Si alguien cambia un dato directo en la base, AES-GCM falla (`InvalidTag`), la cuenta recibe 401 y se registra
   `identidad_no_verificable`. Al dar de alta una entidad se abre la llave del administrador responsable (verifica su sello),
   así la confianza baja por la jerarquía: LLAVE_MAESTRA → máster → administradores → usuarios y dispositivos.
4. **Máster único en la base.** Se usa `administradores.es_master` (sin tabla `administrador_maestro`). Un índice único impide
   un segundo máster y el código es *fail-closed*: solo es máster quien tiene `es_master = 1` y es el único.

Todo cambio a un dato sellado debe hacerse por un endpoint que abra la llave, cambie el dato y **re-selle**
(`Confianza.llave` → cambiar → `Confianza.resellar` → commit), como hace `cambiar_contrasena`.
Un `UPDATE` manual de un campo sellado deja la cuenta inutilizable (es el comportamiento buscado).

## 2. Cambios en la base de datos
Respecto al esquema `iot2` con `administradores.es_master`, solo se agrega en `administradores`:
```sql
ALTER TABLE administradores
  ADD COLUMN master_unico TINYINT GENERATED ALWAYS AS (IF(es_master = 1, 1, NULL)) STORED,
  ADD UNIQUE KEY uq_master_unico (master_unico);
```
No hay columnas nuevas para el sello. El sello cambia el AAD de `llave_hmac_cifrada`: **las cuentas creadas antes
de este cambio no abren su llave**; hay que desplegar sobre una base `iot2` vacía (o volver a establecer la confianza de cada cuenta).

## 3. Archivos (carpeta `backend/`)
Nuevos: `seguridad/sello.py` (campos sellados + SHA-256), `seguridad/provisional.py` (generador de contraseña).

Cambiados:
| Archivo | Cambio |
|---|---|
| `seguridad/cifrado.py` | `contexto_identidad` incluye el resumen del sello (`iot2/identidad/v2/...`) |
| `seguridad/confianza.py` | `llave` verifica y audita `identidad_no_verificable`; nuevo `resellar`; `establecer` con el mismo contexto |
| `controllers/contrasenas_controller.py` | acción `cambiar_contrasena`: abre llave, cambia hash y bandera, re-sella, un commit |
| `controllers/sesiones_controller.py` | guarda de sesión limitada; rama `cambiar_contrasena`; cierra sesión al cambiar |
| `controllers/usuarios_controller.py` | alta con provisional, bloqueo Redis `altas-personas`, `establecer(cuenta, responsable)` |
| `controllers/autenticacion_controller.py` | el login devuelve `requiere_cambio_contrasena` y `es_maestro` |
| `db/mysql/repositorio.py` | `Identidad.registrado_por`; `es_maestro` desde `es_master` con comprobación de único; `crear_persona(..., contra_cambiada, es_master)` |
| `db/mysql/models/administrador.py`, `esquema_iot2.sql`, `esquema.py` | columna `es_master` + `master_unico` y verificador |
| `schemas/peticiones.py`, `schemas/identidad.py` | acción `cambiar_contrasena`, `AltaPersona`, `CambioContrasena` |
| `herramientas/despliegue.py` | crea el primer administrador con `es_master = 1` antes de `establecer` |

Frontend: `app.py` (ruta `/cambiar-contrasena`, alta sin contraseña, provisional mostrada una vez, salir cierra la sesión del backend),
`cliente_iot/cliente.py`, `templates/administracion.html`, `templates/cambiar_contrasena.html`, `static/js/administracion.js`.

**Simplificaciones del proyecto de demostración (no forman parte de la RoT):** sin MongoDB, sin telemetría, sin los scripts de
`herramientas/` (maestro, cuentas, inspección, dispositivos, confianza, mantenimiento) y bitácora solo a archivo. Al llevar los cambios
a un proyecto completo no se deben copiar `index.py`, `config.py`, `db/comprobaciones.py` ni `seguridad/auditoria.py`.

## 4. Cómo correrlo (requiere Docker y Python 3.12+)
```powershell
docker compose up -d                      # MariaDB (esquema iot2) + Redis
cd backend
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
.\.venv\Scripts\python.exe herramientas\despliegue.py     # crea LLAVE_MAESTRA y el administrador máster
.\.venv\Scripts\python.exe -m uvicorn index:app --port 8000
# otra terminal
cd frontend
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py         # http://127.0.0.1:5000/admin
```
Backend y frontend deben correr en la misma computadora (el backend deja las llaves de cada cuenta en `frontend/privado_iot2`).
Para empezar de cero: `docker compose down -v` y borrar `backend/.env`, `frontend/privado_iot2` y `privado_dispositivos_iot2`.
