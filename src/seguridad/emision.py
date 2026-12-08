"""Emisión de identidad: la parte de la raíz de confianza que llena los campos que NO vienen en el registro.

Quien registra solo declara sus datos (nombre, apellido, correo, usuario opcional; o nombre y tipo del
dispositivo). Todo lo demás lo decide este proceso y nunca se acepta de la petición:
identificadores privado y público, nombre de usuario por omisión, activo = 0 (se activa al establecer la
confianza), contra_cambiada = 0 y es_master (0 salvo el despliegue). La llave de identidad y su sello los
agrega después Confianza.establecer.
"""
from db.mysql.models import Aplicacion, Dispositivo
from db.mysql.repositorio import RepositorioIdentidades


class Emision:
    def __init__(self, db):
        self.repo = RepositorioIdentidades(db)

    def persona(self, tipo, datos, *, es_master=0):
        privado, publico = self.repo.ids(self.repo.tabla(tipo))
        usuario = datos.usuario or self.repo.usuario_automatico(tipo, datos.correo.strip().lower())
        return {'id_priv': privado, 'id_pub': publico, 'usuario': usuario, 'activo': 0,
                'es_master': es_master if tipo == 'administrador' else 0, 'contra_cambiada': 0}

    def dispositivo(self):
        privado, publico = self.repo.ids(Dispositivo)
        return {'id_priv': privado, 'id_pub': publico, 'activo': 0}

    def aplicacion(self):
        privado, publico = self.repo.ids(Aplicacion)
        return {'id_priv': privado, 'id_pub': publico, 'activo': 0}
