import unittest
from unittest.mock import patch

from seguridad import codigo_aplicacion
from seguridad.protocolo import Protocolo
from schemas.peticiones import LoginHmac
from schemas.usuario_schema import UsuarioPerfilActualizar
from verificador_aplicaciones import verificar


class CodigoAplicacionTests(unittest.TestCase):
    def setUp(self):
        self.llave = bytes(range(32))
        self.id_aplicacion = 1234
        self.ahora = 1_800_000_000
        self.codigo = codigo_aplicacion.generar(self.llave, self.id_aplicacion, self.ahora)

    def test_codigo_contiene_firma_valida(self):
        emitido, firma = codigo_aplicacion.leer(self.codigo)
        self.assertEqual(emitido, self.ahora)
        self.assertEqual(
            firma,
            codigo_aplicacion.firmar(self.llave, self.id_aplicacion, emitido),
        )

    def test_verificador_acepta_codigo_vigente(self):
        with (
            patch('verificador_aplicaciones._llave_aplicacion', return_value=self.llave),
            patch('verificador_aplicaciones.time.time', return_value=self.ahora),
            patch('verificador_aplicaciones.Auditoria.registrar'),
        ):
            self.assertTrue(verificar(self.id_aplicacion, self.codigo))

    def test_verificador_rechaza_codigo_vencido(self):
        with (
            patch('verificador_aplicaciones._llave_aplicacion', return_value=self.llave),
            patch('verificador_aplicaciones.time.time', return_value=self.ahora + 61),
            patch('verificador_aplicaciones.Auditoria.registrar'),
        ):
            self.assertFalse(verificar(self.id_aplicacion, self.codigo))

    def test_verificador_rechaza_codigo_de_otra_llave(self):
        with (
            patch('verificador_aplicaciones._llave_aplicacion', return_value=bytes(32)),
            patch('verificador_aplicaciones.time.time', return_value=self.ahora),
            patch('verificador_aplicaciones.Auditoria.registrar'),
        ):
            self.assertFalse(verificar(self.id_aplicacion, self.codigo))

    def test_login_hmac_cifra_y_firma_requisitos_de_aplicacion(self):
        identidad = {
            'id_cliente': self.id_aplicacion,
            'llave': Protocolo.base64(self.llave),
        }
        configuracion = {
            'servidor': Protocolo.servidor,
            'version': 3,
            'metodo': 'hmac',
            'epoca': 'prueba',
        }
        paquete = Protocolo.login(
            identidad,
            'aplicacion',
            configuracion,
            requisitos={'codigo_verificacion': self.codigo},
        )
        contenido = Protocolo.abrir(paquete, self.llave, self.id_aplicacion)
        login = LoginHmac.model_validate(contenido)
        mensaje = {clave: valor for clave, valor in contenido.items() if clave != 'firma'}

        self.assertEqual(login.codigo_verificacion, self.codigo)
        self.assertEqual(login.firma, Protocolo.firma(self.llave, 'aplicacion', mensaje))

    def test_requisitos_no_pueden_reemplazar_campos_del_login(self):
        identidad = {
            'id_cliente': self.id_aplicacion,
            'llave': Protocolo.base64(self.llave),
        }
        configuracion = {
            'servidor': Protocolo.servidor,
            'version': 3,
            'metodo': 'hmac',
            'epoca': 'prueba',
        }

        with self.assertRaises(ValueError):
            Protocolo.login(
                identidad,
                'aplicacion',
                configuracion,
                requisitos={'nonce': 'reemplazo'},
            )

    def test_perfil_usuario_normaliza_y_rechaza_campos_extra(self):
        perfil = UsuarioPerfilActualizar(
            usuario='  alias_nuevo ',
            contrasena_actual='contrasena-valida',
        )
        self.assertEqual(perfil.usuario, 'alias_nuevo')
        with self.assertRaises(ValueError):
            UsuarioPerfilActualizar(
                usuario='alias_nuevo',
                contrasena_actual='contrasena-valida',
                correo='no-autorizado@example.test',
            )


if __name__ == '__main__':
    unittest.main()
