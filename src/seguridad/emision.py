
from db.mysql.models import Aplicacion, Dispositivo
from db.mysql.repositorio import RepositorioIdentidades


class Emision:
    def __init__(self, db):
        self.repo = RepositorioIdentidades(db)

    def persona(self, tipo, datos, *, es_master=0):
        privado, publico = self.repo.ids(self.repo.tabla(tipo))
        return {'id_priv': privado, 'id_pub': publico, 'usuario': datos.usuario, 'activo': 0,
                'es_master': es_master if tipo == 'administrador' else 0, 'contra_cambiada': 0}

    def dispositivo(self):
        privado, publico = self.repo.ids(Dispositivo)
        return {'id_priv': privado, 'id_pub': publico, 'activo': 0}

    def aplicacion(self):
        privado, publico = self.repo.ids(Aplicacion)
        return {'id_priv': privado, 'id_pub': publico, 'activo': 0}
