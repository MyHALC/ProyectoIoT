import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi import HTTPException
from pydantic import ValidationError

from controllers.consumo_disp_controller import ConsumoDispController
from controllers.sesiones_controller import SesionesController
from schemas.consumo_disp_schema import ConsumoDispConsulta
from schemas.sesion_schema import PeticionSesion


class ConsumoInfoDispTests(unittest.TestCase):
    def setUp(self):
        self.controller = ConsumoDispController()

    def test_consulta_acepta_fechas_iso_y_rechaza_rango_invertido(self):
        consulta = ConsumoDispConsulta.model_validate({
            "solo_ultimo": False,
            "desde": "2026-12-06T00:00:00Z",
            "hasta": "2026-12-07T00:00:00Z",
        })
        self.assertFalse(consulta.solo_ultimo)

        with self.assertRaises(ValidationError):
            ConsumoDispConsulta.model_validate({
                "desde": "2026-12-07T00:00:00Z",
                "hasta": "2026-12-06T00:00:00Z",
            })

    def test_usuario_solo_recibe_dispositivos_con_asignacion_activa(self):
        db = Mock()
        db.scalar.return_value = 10
        db.execute.return_value.all.return_value = [
            SimpleNamespace(
                id_priv=31,
                id_pub=501,
                activo=1,
                nombre="Sensor",
                tipo_disp="temperatura",
            )
        ]

        rol, dispositivos = self.controller._obtener_dispositivos_autorizados(
            "usuario", 101, None, db
        )

        self.assertEqual(rol, "usuario")
        self.assertEqual(
            dispositivos,
            {31: {"id_pub_dispositivo": 501, "nombre": "Sensor",
                  "tipo_disp": "temperatura", "activo": True}},
        )
        consulta = str(db.execute.call_args.args[0])
        self.assertIn("usuarios_dispositivos", consulta)
        self.assertIn("usuarios_dispositivos.activo", consulta)

    def test_usuario_recibe_403_al_consultar_dispositivo_no_asignado(self):
        db = Mock()
        db.scalar.side_effect = [10, 31]
        db.execute.return_value.all.return_value = []

        with self.assertRaises(HTTPException) as error:
            self.controller._obtener_dispositivos_autorizados("usuario", 101, 501, db)

        self.assertEqual(error.exception.status_code, 403)

    def test_accion_cifrada_acepta_usuario_y_administrador(self):
        PeticionSesion.model_validate({
            "accion": "consumo_info_disp",
            "datos": {},
            "contador_peticion": 1,
            "emitida": 1800000000,
            "id_sesion": "a" * 43,
            "id_cliente": 101,
            "tipo": "usuario",
            "servidor": "iot-hogar-local-v1",
            "proposito": "comunicacion",
            "direccion": "peticion",
        })
        peticion = SimpleNamespace(accion="consumo_info_disp", datos={})
        db = Mock()

        with patch(
            "controllers.consumo_disp_controller.ConsumoDispController.consumir_desde_entidad",
            return_value={"total": 0, "datos": []},
        ) as consumir:
            for tipo in ("usuario", "administrador"):
                with self.subTest(tipo=tipo):
                    self.assertEqual(
                        SesionesController()._ejecutar_accion(
                            peticion,
                            SimpleNamespace(
                                tipo=tipo,
                                seguridad=SimpleNamespace(contra_cambiada=1),
                            ),
                            db,
                            {},
                        ),
                        (True, {"total": 0, "datos": []}),
                    )
            resultado = SesionesController()._ejecutar_accion(
                peticion, SimpleNamespace(tipo="dispositivo"), db, {}
            )

        self.assertEqual(resultado, (False, "Operación no autorizada."))
        self.assertEqual(consumir.call_count, 2)


if __name__ == "__main__":
    unittest.main()
