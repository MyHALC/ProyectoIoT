import re
from typing import Literal

from fastapi import Header, HTTPException, Request
from redis.exceptions import RedisError

from db.redis.app_session_repository import (
    obtener_sesion_aplicacion,
    registrar_nonce_sal,
)
from schemas.verificacion_frontend_schema import (
    PATRON_ID_SES_APP,
    SesionAppPublica,
    VerificacionFrontendRequest,
    VerificacionFrontendResponse,
)
from seguridad.criptografia import normalizar_operacion, verificar_codigo_hmac_app


RUTA_VERIFICADOR = "/api/verificacion-frontend/verificar"


class VerificacionFrontendController:

    def _resolver_id_ses_app(
        self, id_header: str | None, id_body: str | None
    ) -> str:
        id_header = (id_header or "").strip().lower() or None

        if id_header and id_body and id_header != id_body:
            raise HTTPException(
                status_code=401,
                detail="X-App-Session-Id no coincide con ID_ses_app del paquete",
            )

        id_ses_app = id_header or id_body
        if not id_ses_app:
            raise HTTPException(
                status_code=401,
                detail="Falta ID_ses_app (cabecera X-App-Session-Id o campo del paquete)",
            )

        if not re.match(PATRON_ID_SES_APP, id_ses_app):
            raise HTTPException(
                status_code=401,
                detail="Formato de ID_ses_app inválido",
            )

        return id_ses_app

    def verificar_sesion_y_cors(
        self,
        id_ses_app_header: str | None,
        origen: str | None,
        id_ses_app_body: str | None = None,
        tipo_app_esperado: Literal["users", "admin"] | None = None,
    ) -> tuple[dict, SesionAppPublica]:
        id_ses_app = self._resolver_id_ses_app(id_ses_app_header, id_ses_app_body)

        # 1.- Verifica sesión de aplicación en el Redis central
        try:
            sesion_app = obtener_sesion_aplicacion(id_ses_app)
        except RedisError:
            raise HTTPException(status_code=503, detail="Redis no disponible")
        except RuntimeError:
            raise HTTPException(
                status_code=500, detail="Configuración criptográfica del servidor inválida"
            )

        if sesion_app is None or len(sesion_app["llave_ses_app_bytes"]) != 32:
            raise HTTPException(
                status_code=401,
                detail="Sesión de aplicación inexistente, expirada o revocada",
            )

        # 2.- Verifica rol de aplicación
        if tipo_app_esperado and sesion_app["tipo_app"] != tipo_app_esperado:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"La sesión pertenece al rol '{sesion_app['tipo_app']}', "
                    f"se requiere '{tipo_app_esperado}'"
                ),
            )

        # 3.- Verifica política explícita de origen contra Redis (no sustituye autenticación)
        origen_limpio = (origen or "").strip().rstrip("/").lower()
        origen_sesion = (sesion_app["origen_cors"] or "").strip().rstrip("/").lower()

        if not origen_sesion or not origen_limpio or origen_limpio != origen_sesion:
            raise HTTPException(
                status_code=403,
                detail="Origen faltante o no coincide con el registrado en la sesión",
            )

        sesion_publica = SesionAppPublica(
            APP=sesion_app["APP"],
            tipo_app=sesion_app["tipo_app"],
            nombre_app=sesion_app["nombre_app"],
            origen_cors=sesion_app["origen_cors"],
            segundos_restantes=int(sesion_app["segundos_restantes"]),
        )
        return sesion_app, sesion_publica

    def verificar_paquete_frontend(
        self,
        datos: VerificacionFrontendRequest,
        id_ses_app_header: str | None,
        origen: str | None,
        operacion_http: str | None = None,
        tipo_app_forzado: Literal["users", "admin"] | None = None,
    ) -> VerificacionFrontendResponse:
        if tipo_app_forzado and datos.tipo_app_esperado != tipo_app_forzado:
            raise HTTPException(
                status_code=403,
                detail=f"Operación exclusiva para el rol '{tipo_app_forzado}'",
            )

        rol_efectivo = tipo_app_forzado or datos.tipo_app_esperado

        # 1.- Verifica sesión Redis, rol obligatorio y origen
        sesion_app, sesion_publica = self.verificar_sesion_y_cors(
            id_ses_app_header=id_ses_app_header,
            origen=origen,
            id_ses_app_body=datos.ID_ses_app,
            tipo_app_esperado=rol_efectivo,
        )

        # 2.- En endpoints concretos exige que la operación firmada coincida con la ruta real
        if operacion_http:
            op_http = normalizar_operacion(operacion_http)
            if op_http.split(" ", 1)[1] != RUTA_VERIFICADOR and datos.operacion != op_http:
                raise HTTPException(
                    status_code=401,
                    detail="La operación firmada no coincide con el endpoint invocado",
                )

        # 3.- Verifica código HMAC-SHA256 canónico v2 (antes de consumir el nonce)
        if not verificar_codigo_hmac_app(
            llave_ses_app_32=sesion_app["llave_ses_app_bytes"],
            id_ses_app=sesion_app["ID_ses_app"],
            tipo_app=sesion_app["tipo_app"],
            operacion=datos.operacion,
            id_c=datos.Id_c,
            pl_c=datos.PL_c,
            sal=datos.sal,
            codigo=datos.codigo,
        ):
            raise HTTPException(
                status_code=401,
                detail="Código HMAC de aplicación inválido (mensaje, contexto o sal alterados)",
            )

        # 4.- Protección anti-replay atómica en Redis (SET ... EX 300 NX)
        try:
            aceptado = registrar_nonce_sal(sesion_app["ID_ses_app"], datos.sal)
        except RedisError:
            raise HTTPException(status_code=503, detail="Redis no disponible")

        if not aceptado:
            raise HTTPException(
                status_code=401,
                detail="Nonce/sal repetido: petición bloqueada por anti-replay",
            )

        return VerificacionFrontendResponse(
            mensaje="Paquete del frontend verificado correctamente",
            valido=True,
            Id_c=str(datos.Id_c),
            operacion=datos.operacion,
            sesion_app=sesion_publica,
        )


verificacion_frontend_controller = VerificacionFrontendController()


# Dependencias reutilizables (Depends) para proteger todos los endpoints en src/index.py
def verificar_frontend(
    datos: VerificacionFrontendRequest,
    request: Request,
    x_app_session_id: str | None = Header(default=None),
    x_app_origin: str | None = Header(default=None),
) -> VerificacionFrontendResponse:
    origen = request.headers.get("origin") or x_app_origin
    verificacion = verificacion_frontend_controller.verificar_paquete_frontend(
        datos=datos,
        id_ses_app_header=x_app_session_id,
        origen=origen,
        operacion_http=f"{request.method} {request.url.path}",
    )
    request.state.verificacion_frontend = verificacion
    request.state.sesion_app = verificacion.sesion_app
    return verificacion


def verificar_sesion_app(
    request: Request,
    x_app_session_id: str | None = Header(default=None),
    x_app_origin: str | None = Header(default=None),
) -> SesionAppPublica:
    origen = request.headers.get("origin") or x_app_origin
    _, sesion_publica = verificacion_frontend_controller.verificar_sesion_y_cors(
        id_ses_app_header=x_app_session_id,
        origen=origen,
    )
    request.state.sesion_app = sesion_publica
    return sesion_publica


def requerir_frontend_rol(
    tipo_app: Literal["users", "admin"],
    con_paquete: bool = True,
):
    if con_paquete:
        def _dep_paquete(
            datos: VerificacionFrontendRequest,
            request: Request,
            x_app_session_id: str | None = Header(default=None),
            x_app_origin: str | None = Header(default=None),
        ) -> VerificacionFrontendResponse:
            origen = request.headers.get("origin") or x_app_origin
            verificacion = verificacion_frontend_controller.verificar_paquete_frontend(
                datos=datos,
                id_ses_app_header=x_app_session_id,
                origen=origen,
                operacion_http=f"{request.method} {request.url.path}",
                tipo_app_forzado=tipo_app,
            )
            request.state.verificacion_frontend = verificacion
            request.state.sesion_app = verificacion.sesion_app
            return verificacion

        return _dep_paquete

    def _dep_cabeceras(
        request: Request,
        x_app_session_id: str | None = Header(default=None),
        x_app_origin: str | None = Header(default=None),
    ) -> SesionAppPublica:
        origen = request.headers.get("origin") or x_app_origin
        _, sesion_publica = verificacion_frontend_controller.verificar_sesion_y_cors(
            id_ses_app_header=x_app_session_id,
            origen=origen,
            tipo_app_esperado=tipo_app,
        )
        request.state.sesion_app = sesion_publica
        return sesion_publica

    return _dep_cabeceras
