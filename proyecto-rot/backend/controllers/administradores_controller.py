from .usuarios_controller import UsuariosController
from db.mysql.repositorio import RepositorioIdentidades

class AdministradoresController(UsuariosController):
    tipo = 'administrador'

    @staticmethod
    def listar(db):
        return [
            entidad.publica()
            for entidad in RepositorioIdentidades(db).listar('administrador')
        ]
