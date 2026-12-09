# ProyectoIoT — Backend

Backend FastAPI de ProyectoIoT. Conserva la implementación original de identidades,
autenticación, cifrado, sesiones, endpoints, entidades, validaciones y persistencia.

## Estructura
- `src/`: aplicación FastAPI, controladores, rutas, esquemas, seguridad y persistencia.
- `src/db/mysql/`: modelos y repositorio MariaDB.
- `src/db/redis/`: almacenamiento de sesiones y autenticación.
- `src/db/mongodb/`: conexión, modelo y operaciones de telemetría.
- `src/iot2.sql`: esquema SQL incluido en el proyecto.

## Preparación
1. Instala Python compatible con el proyecto y crea un entorno virtual.
2. Instala dependencias: `python -m pip install -r requirements.txt`.
3. Copia `.env.example` como `src/.env` y configura MariaDB, Redis y MongoDB.
   `src/config.py` carga ese archivo. No compartas ni subas `.env`.
4. Prepara una base MariaDB nueva siguiendo las instrucciones del esquema. No importes
   el SQL sobre una instalación existente sin revisar las migraciones.
5. Desde `src/`, ejecuta `python -m herramientas.despliegue`.
6. Prepara la colección Time Series de MongoDB:

   `python -m herramientas.mantenimiento preparar-mongo`

7. Comprueba servicios:

   `python -m herramientas.mantenimiento conexiones`

8. Inicia desde `src/` con `python index.py`. Dirección: `http://127.0.0.1:8000`.

## MongoDB
La conexión está implementada en `src/db/mongodb/connection.py` y `src/db/mongo.py`.
La colección `registros_iot` se prepara explícitamente con el comando anterior; el
arranque normal no crea colecciones automáticamente. Comprobación HTTP:
`GET /api/registros-iot/conexion`.

El frontend se entrega en un repositorio separado y debe apuntar a este backend mediante
`BACKEND_URL`. No incluyas `.env`, almacenes privados de identidades ni llaves maestras
en Git o en los ZIP.
