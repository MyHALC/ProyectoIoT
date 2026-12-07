"""Pruebas automatizadas del Módulo de Verificación Frontend (Backend - Issue #10 / PR #6)."""
import base64
import os
import secrets
import sys
import threading
import time
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from redis import Redis
from redis.exceptions import RedisError

RAUL_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = RAUL_DIR / "backend"
SRC_DIR = RAUL_DIR.parents[1] / "src" if len(RAUL_DIR.parents) >= 2 else Path("__none__")

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if (SRC_DIR / "db" / "redis" / "connection.py").is_file() and str(SRC_DIR) not in sys.path:
    sys.path.append(str(SRC_DIR))

LLAVE_MAESTRA_PRUEBA = base64.b64encode(os.urandom(32)).decode("ascii")
os.environ["LLAVE_MAESTRA"] = LLAVE_MAESTRA_PRUEBA
os.environ["ORIGENES_CORS"] = "https://users.test.local,https://admin.test.local"
os.environ["VERIFICACION_NONCE_TTL"] = "300"

if not (SRC_DIR / "db" / "redis" / "connection.py").is_file():
    import db.redis as pkg_redis

    mod_conn = types.ModuleType("db.redis.connection")
    mod_conn.redis_client = None
    sys.modules["db.redis.connection"] = mod_conn
    pkg_redis.connection = mod_conn

import db.redis.connection as redis_conn
import db.redis.app_session_repository as app_repo
from controllers.verificacion_frontend_controller import (
    requerir_frontend_rol,
    verificar_sesion_app,
)
from middleware.cors_frontend import configurar_cors, registrar_verificacion_frontend
from seguridad.criptografia import (
    calcular_codigo_hmac_app,
    cifrar_payload_aes_gcm,
    normalizar_operacion,
    obtener_maestra_servidor,
)


def _armar_paquete(
    llave_app: bytes,
    id_ses_app: str,
    tipo_app: str,
    origen: str,
    metodo: str,
    ruta: str,
    id_c: str | int,
    datos: dict,
    sal: str | None = None,
) -> tuple[dict, dict]:
    sal_uso = sal or secrets.token_urlsafe(16)
    operacion = normalizar_operacion(metodo, ruta)
    pl_c = cifrar_payload_aes_gcm(llave_app, datos)
    codigo = calcular_codigo_hmac_app(
        llave_app, id_ses_app, tipo_app, operacion, id_c, pl_c, sal_uso
    )
    body = {
        "Id_c": id_c,
        "PL_c": pl_c,
        "sal": sal_uso,
        "codigo": codigo,
        "operacion": operacion,
        "tipo_app_esperado": tipo_app,
    }
    headers = {
        "Content-Type": "application/json",
        "X-App-Session-Id": id_ses_app,
        "Origin": origen,
    }
    return body, headers


def _obtener_redis_pruebas():
    cliente = Redis(
        host=os.getenv("REDIS_HOST", "127.0.0.1"),
        port=int(os.getenv("REDIS_PORT", "6379")),
        db=int(os.getenv("REDIS_DB", "0")),
        password=os.getenv("REDIS_PASSWORD") or None,
        decode_responses=True,
        protocol=2,
        socket_connect_timeout=2,
        socket_timeout=3,
    )
    cliente.ping()
    return cliente


def _construir_app() -> FastAPI:
    app = FastAPI()
    configurar_cors(app)
    registrar_verificacion_frontend(app)

    @app.post("/api/protegido/paquete-admin")
    def ruta_paquete_admin(verif=Depends(requerir_frontend_rol("admin", con_paquete=True))):
        return {"ok": True, "id_c": verif.Id_c, "rol": verif.sesion_app.tipo_app}

    @app.patch("/api/protegido/estado/{id_pub}")
    def ruta_patch_admin(
        id_pub: int,
        datos: dict,
        sesion=Depends(requerir_frontend_rol("admin", con_paquete=False)),
    ):
        return {"ok": True, "id_pub": id_pub, "estado": datos.get("estado"), "rol": sesion.tipo_app}

    @app.get("/api/protegido/solo-app")
    def ruta_get_app(sesion=Depends(verificar_sesion_app)):
        return {"ok": True, "app": sesion.APP, "tipo_app": sesion.tipo_app}

    return app


class TestVerificacionFrontend(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.redis_test = _obtener_redis_pruebas()
        redis_conn.redis_client = cls.redis_test
        app_repo.redis_client = cls.redis_test
        cls.client = TestClient(_construir_app())

    def setUp(self):
        self.claves_limpiar = []
        self.id_users, self.key_users = app_repo.crear_sesion_aplicacion(
            101, "users", "Frontend Usuarios", "https://users.test.local"
        )
        self.claves_limpiar.append(app_repo._clave_sesion_app(self.id_users))

        self.id_admin, self.key_admin = app_repo.crear_sesion_aplicacion(
            202, "admin", "Frontend Admin", "https://admin.test.local"
        )
        self.claves_limpiar.append(app_repo._clave_sesion_app(self.id_admin))

    def tearDown(self):
        if self.claves_limpiar:
            self.redis_test.delete(*self.claves_limpiar)

    def _limpiar_nonce(self, id_ses_app: str, sal: str):
        self.claves_limpiar.append(app_repo._clave_nonce_app(id_ses_app, sal))

    def test_01_llave_maestra_sin_fallback(self):
        prev = os.environ.get("LLAVE_MAESTRA")
        try:
            for invalida in ("", "base64-invalido$$$", base64.b64encode(b"16bytes_cortos!!").decode()):
                os.environ["LLAVE_MAESTRA"] = invalida
                with self.assertRaises(RuntimeError) as ctx:
                    obtener_maestra_servidor()
                if invalida:
                    self.assertNotIn(invalida, str(ctx.exception))
        finally:
            if prev is not None:
                os.environ["LLAVE_MAESTRA"] = prev

    def test_02_flujo_valido_users_y_admin(self):
        body, headers = _armar_paquete(
            self.key_users, self.id_users, "users", "https://users.test.local",
            "POST", "/api/verificacion-frontend/verificar", "Usuario@Correo.MX", {"accion": "consultar"},
        )
        self._limpiar_nonce(self.id_users, body["sal"])
        r1 = self.client.post("/api/verificacion-frontend/verificar", json=body, headers=headers)
        self.assertEqual(r1.status_code, 200, r1.text)
        self.assertEqual(r1.json()["Id_c"], "usuario@correo.mx")

        body2, hdr2 = _armar_paquete(
            self.key_admin, self.id_admin, "admin", "https://admin.test.local",
            "POST", "/api/protegido/paquete-admin", 42, {"accion": "admin"},
        )
        self._limpiar_nonce(self.id_admin, body2["sal"])
        r2 = self.client.post("/api/protegido/paquete-admin", json=body2, headers=hdr2)
        self.assertEqual(r2.status_code, 200, r2.text)

    def test_03_hmac_invalido_y_alteracion_no_queman_nonce(self):
        body, headers = _armar_paquete(
            self.key_users, self.id_users, "users", "https://users.test.local",
            "POST", "/api/verificacion-frontend/verificar", 7, {"x": 1},
        )
        self._limpiar_nonce(self.id_users, body["sal"])

        self.assertEqual(
            self.client.post("/api/verificacion-frontend/verificar", json=dict(body, codigo="0" * 64), headers=headers).status_code,
            401,
        )
        self.assertEqual(
            self.client.post("/api/verificacion-frontend/verificar", json=dict(body, operacion="POST /api/otra"), headers=headers).status_code,
            401,
        )
        self.assertEqual(
            self.client.post("/api/verificacion-frontend/verificar", json=body, headers=headers).status_code,
            200,
        )

    def test_04_antireplay_concurrente_20_hilos(self):
        sal = secrets.token_urlsafe(16)
        body, headers = _armar_paquete(
            self.key_users, self.id_users, "users", "https://users.test.local",
            "POST", "/api/verificacion-frontend/verificar", 99, {"replay": True}, sal=sal,
        )
        self._limpiar_nonce(self.id_users, sal)

        n_hilos = 20
        barrera = threading.Barrier(n_hilos)

        def enviar(_):
            barrera.wait()
            return self.client.post("/api/verificacion-frontend/verificar", json=body, headers=headers).status_code

        with ThreadPoolExecutor(max_workers=n_hilos) as pool:
            codigos = list(pool.map(enviar, range(n_hilos)))

        self.assertEqual(codigos.count(200), 1)
        self.assertEqual(codigos.count(401), n_hilos - 1)

    def test_05_sesion_inexistente_revocada_expirada_y_corrupta(self):
        b_no, h_no = _armar_paquete(
            self.key_users, secrets.token_hex(16), "users", "https://users.test.local",
            "POST", "/api/verificacion-frontend/verificar", 1, {"a": 1},
        )
        self.assertEqual(self.client.post("/api/verificacion-frontend/verificar", json=b_no, headers=h_no).status_code, 401)

        id_rev, key_rev = app_repo.crear_sesion_aplicacion(300, "users", "Rev", "https://users.test.local")
        self.assertTrue(app_repo.revocar_sesion_aplicacion(id_rev))
        b_rev, h_rev = _armar_paquete(
            key_rev, id_rev, "users", "https://users.test.local",
            "POST", "/api/verificacion-frontend/verificar", 1, {"a": 1},
        )
        self.assertEqual(self.client.post("/api/verificacion-frontend/verificar", json=b_rev, headers=h_rev).status_code, 401)

        id_exp, key_exp = app_repo.crear_sesion_aplicacion(301, "users", "Exp", "https://users.test.local", ttl=1)
        self.claves_limpiar.append(app_repo._clave_sesion_app(id_exp))
        time.sleep(1.15)
        b_exp, h_exp = _armar_paquete(
            key_exp, id_exp, "users", "https://users.test.local",
            "POST", "/api/verificacion-frontend/verificar", 1, {"a": 1},
        )
        self.assertEqual(self.client.post("/api/verificacion-frontend/verificar", json=b_exp, headers=h_exp).status_code, 401)

        id_cor, key_cor = app_repo.crear_sesion_aplicacion(302, "users", "Cor", "https://users.test.local")
        c_cor = app_repo._clave_sesion_app(id_cor)
        self.claves_limpiar.append(c_cor)
        self.redis_test.hset(c_cor, "Key_app", "s1.AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBB")
        b_cor, h_cor = _armar_paquete(
            key_cor, id_cor, "users", "https://users.test.local",
            "POST", "/api/verificacion-frontend/verificar", 1, {"a": 1},
        )
        self.assertEqual(self.client.post("/api/verificacion-frontend/verificar", json=b_cor, headers=h_cor).status_code, 401)

    def test_06_cors_origen_y_roles(self):
        r_opt = self.client.options(
            "/api/protegido/estado/5",
            headers={
                "Origin": "https://admin.test.local",
                "Access-Control-Request-Method": "PATCH",
                "Access-Control-Request-Headers": "Content-Type, X-App-Session-Id, X-App-Origin, X-Telemetry-Key",
            },
        )
        self.assertEqual(r_opt.status_code, 200)
        self.assertIn("PATCH", r_opt.headers.get("access-control-allow-methods", ""))

        r_bad = self.client.options(
            "/api/protegido/estado/5",
            headers={"Origin": "https://evil.local", "Access-Control-Request-Method": "PATCH"},
        )
        self.assertEqual(r_bad.status_code, 400)

        self.assertEqual(self.client.get("/api/protegido/solo-app", headers={"X-App-Session-Id": self.id_users}).status_code, 403)
        self.assertEqual(
            self.client.get("/api/protegido/solo-app", headers={"X-App-Session-Id": self.id_users, "Origin": "https://admin.test.local"}).status_code,
            403,
        )

        hdr_u = {"Content-Type": "application/json", "X-App-Session-Id": self.id_users, "Origin": "https://users.test.local"}
        hdr_a = {"Content-Type": "application/json", "X-App-Session-Id": self.id_admin, "Origin": "https://admin.test.local"}
        self.assertEqual(self.client.patch("/api/protegido/estado/5", json={"estado": "activo"}, headers=hdr_u).status_code, 403)
        self.assertEqual(self.client.patch("/api/protegido/estado/5", json={"estado": "activo"}, headers=hdr_a).status_code, 200)

    def test_07_redis_caido_y_pydantic_estricto(self):
        hdr = {"X-App-Session-Id": self.id_users, "Origin": "https://users.test.local"}
        with patch("controllers.verificacion_frontend_controller.obtener_sesion_aplicacion", side_effect=RedisError("down")):
            self.assertEqual(self.client.get("/api/protegido/solo-app", headers=hdr).status_code, 503)

        body, headers = _armar_paquete(
            self.key_users, self.id_users, "users", "https://users.test.local",
            "POST", "/api/verificacion-frontend/verificar", 10, {"x": 1},
        )
        body_sin_rol = dict(body)
        body_sin_rol.pop("tipo_app_esperado")
        self.assertEqual(self.client.post("/api/verificacion-frontend/verificar", json=body_sin_rol, headers=headers).status_code, 422)
        self.assertEqual(self.client.post("/api/verificacion-frontend/verificar", json=dict(body, extra="no"), headers=headers).status_code, 422)


if __name__ == "__main__":
    unittest.main(verbosity=2)
