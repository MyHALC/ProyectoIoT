# Integración: aplicaciones (Karen)

Las aplicaciones (frontends) son un tipo de identidad nuevo, `aplicacion`, que usa la autenticación,
las sesiones y la raíz de confianza que ya existían (Jordi, Andrea, Luis, Ariam). No se reescribió ningún módulo.

## Flujo
1. **Alta:** solo el administrador máster registra una aplicación (`POST /api/aplicaciones/registro/`,
   paquete cifrado con su sesión, acción `registrar_aplicacion`, datos `{nombre, tipo_app: admin|users, origen_cors?}`).
   La RoT emite `id_priv`/`id_pub`, crea su llave, la cifra con LLAVE_MAESTRA sellada con los datos de alta
   (nombre, tipo_app, origen_cors y el máster que la registró) y la deja en el almacén local
   `privado_aplicaciones_iot2/`. Ese `id_pub` + llave son los datos con los que la aplicación inicia sesión.
2. **Login:** `POST /api/aplicaciones/reto/` y `POST /api/aplicaciones/login/`, igual que los demás tipos,
   pero el contenido cifrado trae `codigo_verificacion` (y nunca contraseña).
3. **Servidor:** `AutenticacionController.iniciar` llama automáticamente a
   `verificador_aplicaciones.verificar(id_aplicacion, codigo_verificacion)`. Solo si devuelve `True` se crea la sesión,
   que para aplicaciones dura **4 horas** (`MINUTOS_SESION_APLICACION`, por omisión 240).
4. **Cliente:** `cliente/cliente_autenticacion.py` → `ClienteAutenticacion(..., obtener_requisitos=requisitos_aplicacion(identidad))`.
   `obtener_requisitos` devuelve `{'codigo_verificacion': <código nuevo>}` en cada login.
5. **Reintegración:** si una petición recibe 401 (sesión vencida o cerrada), el cliente vuelve a iniciar sesión:
   pide un código nuevo y el servidor lo verifica otra vez.

## Código de verificación (`seguridad/codigo_aplicacion.py`)
`"<emitido>.<nonce>.<firma>"`: firma = HMAC-SHA256 con una llave derivada (HKDF) de la llave de la aplicación,
sobre `[id_aplicacion, emitido, nonce]`. `verificar` exige: formato correcto, máximo 60 s de diferencia,
aplicación activa con sello vigente, firma correcta y nonce no usado antes (Redis). Si no, `False`.

## Archivos
Nuevos: `verificador_aplicaciones.py`, `seguridad/codigo_aplicacion.py`, `cliente/cliente_autenticacion.py`,
`routes/aplicaciones_routes.py`, `db/mysql/models/aplicacion*.py` (4), `pruebas/prueba_aplicaciones.py`,
`herramientas/aplicaciones.py` (alta de una aplicación desde la terminal, como `herramientas/dispositivos.py`),
`pruebas/contrasena_inicial.py` (ayudante para cambiar la contraseña provisional del máster antes de entrar por el front).

Modificados (solo para aceptar el tipo `aplicacion`): `config.py` (duración 4 h), `index.py` (rutas),
`iot2.sql` (4 tablas de aplicaciones), `db/mysql/models/__init__.py`, `db/mysql/repositorio.py`,
`db/redis/session_repository.py` (tipo y TTL por tipo), `seguridad/protocolo.py` (tipo y `requisitos` en `login`),
`seguridad/sesiones.py` (TTL por tipo), `seguridad/sello.py`, `seguridad/emision.py`, `seguridad/almacen_llaves.py`,
`seguridad/confianza.py` (revocar con `''`), `schemas/peticiones.py` (`codigo_verificacion`), `schemas/sesion_schema.py`,
`schemas/identidad.py` (`RegistroAplicacion`), `controllers/autenticacion_controller.py`,
`controllers/sesiones_controller.py`, `controllers/registro_controller.py`, `herramientas/despliegue.py`
(cuenta las llaves de aplicaciones y las pasa al nuevo máster si se reemplaza), `herramientas/inspeccion.py`.

## Base de datos
`aplicaciones_seguridad.llave_hmac_cifrada` es `NOT NULL` en el esquema del equipo de BD: `''` significa "sin llave".
Una base creada antes de este cambio necesita las 4 tablas de aplicaciones (están en `iot2.sql` y en el `iot2 (2).sql` de Wilmer).

## Prueba
Desde `src`: `python pruebas/prueba_aplicaciones.py` (modo reto) y `python pruebas/prueba_aplicaciones.py hmac`.
Crea y borra su propia base `iot2_pruebas_...`; no toca `iot2`. Credenciales de MariaDB con `PRUEBAS_DB_USER`/`PRUEBAS_DB_PASSWORD` (root/root por omisión).
