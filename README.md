# ProyectoIoT_Backend

Backend general aprobado: conserva el código de `src/`, sus rutas FastAPI, controladores,
esquemas, seguridad, protocolo de autenticación y acceso a MariaDB, Redis y MongoDB.

## Alcance de esta separación

- Se conservó íntegramente el contenido funcional de `src/` del ZIP original.
- Se retiró la carpeta `frontend/` antigua, que contenía una interfaz Flask separada.
- Se retiró Flask de `requirements.txt`: el código de `src/` no importa Flask y el mini backend
  ahora vive en el proyecto Frontend.
- No se cambiaron endpoints, controladores, modelos, autenticación reto/HMAC ni cifrado.
- No se incluyeron `.env`, llaves privadas, almacenes locales ni datos de ejecución.

## Instalación

Requiere Python compatible con las dependencias fijadas, MariaDB/MySQL, Redis y MongoDB.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Completa `.env` con los datos locales. No compartas ese archivo.

## Ejecución

Desde la carpeta del proyecto:

```powershell
cd src
python main.py
```

El servidor queda configurado en `http://127.0.0.1:8000`.
La documentación interactiva de FastAPI se encuentra en `http://127.0.0.1:8000/docs`.

Antes de iniciar, debe haberse realizado el despliegue inicial y generado la llave maestra
con las herramientas existentes del proyecto. Consulta `src/herramientas/despliegue.py`
y las instrucciones del equipo responsable del backend.

## Rutas

Las rutas oficiales están registradas en `src/index.py` y se conservan sin renombrar.
Incluyen `/api/usuarios`, `/api/administradores`, `/api/dispositivos`,
`/api/sesiones`, `/api/comunicacion`, `/api/registros-iot` y
`/api/autenticacion/configuracion/`.

## Seguridad

- No subir `.env`, llaves maestras, llaves privadas ni carpetas `privado*`.
- Mantener `AUTENTICACION_MODO=reto` según el despliegue aprobado.
- No cambiar el protocolo ni crear autenticación paralela en el mini backend.
