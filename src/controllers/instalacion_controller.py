from db.mysql.models import Instalacion
from .administradores_controller import AdministradoresController


class InstalacionController:
    @staticmethod
    def consultar_instalacion(db, responsable):
        AdministradoresController.validar_master(responsable, db)
        return InstalacionController.respuesta(db.get(Instalacion, 1))

    @staticmethod
    def respuesta(instalacion):
        return {'id_install': instalacion.id_install,
                'instalacion_asegurada': bool(instalacion.instalacion_asegurada),
                'fecha_actualizacion': instalacion.fecha_actualizacion.isoformat() if instalacion.fecha_actualizacion else None}

    @staticmethod
    def actualizar_instalacion(datos, db, responsable):
        AdministradoresController.validar_master(responsable, db)
        instalacion = db.get(Instalacion, 1)
        instalacion.instalacion_asegurada = int(datos.instalacion_asegurada)
        db.commit()
        db.refresh(instalacion)
        return InstalacionController.respuesta(instalacion)
