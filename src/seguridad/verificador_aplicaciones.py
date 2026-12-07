"""Único punto de conexión con el verificador que entregará el otro equipo."""
import importlib
import os
from fastapi import HTTPException


class VerificadorAplicaciones:
    def __init__(self, verificar=None):
        self.funcion = verificar

    def verificar(self, id_aplicacion, codigo_verificacion):
        # No crea códigos ni sustituye su validación por una comprobación local.
        try:
            funcion = self.funcion
            if funcion is None:
                nombre = os.getenv('MODULO_VERIFICADOR_APLICACIONES', 'verificador_aplicaciones')
                modulo = importlib.import_module(nombre)
                funcion = modulo.verificar
            valido = funcion(id_aplicacion=id_aplicacion, codigo_verificacion=codigo_verificacion)
        except Exception as error:
            raise HTTPException(503, detail='El verificador externo de aplicaciones no está disponible.') from error
        # El contrato externo exige True; una respuesta desconocida nunca autoriza.
        if valido is not True:
            raise HTTPException(401, detail='Código de verificación de aplicación inválido.')


verificador_aplicaciones = VerificadorAplicaciones()
