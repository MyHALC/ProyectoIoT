from schemas.dispositivo_schema import DispositivoActualizar
from fastapi import HTTPException
from db.mysql.repositorio import RepositorioIdentidades
from seguridad.confianza import Confianza
from sqlalchemy import select
from db.mysql.models import DispositivoRegistrado
from schemas.dispositivo_schema import DispositivoConsultaID, DispositivoConsultaAdministrador


class DispositivosController:
    @staticmethod
    def consultar_por_id(datos, db, responsable):
        consulta = DispositivoConsultaID.model_validate(datos)
        entidad = RepositorioIdentidades(db).por_id('dispositivo', consulta.id_pub)
        if entidad is None or (not responsable.fila.es_master and db.get(
                DispositivoRegistrado, (responsable.id_priv, entidad.id_priv)) is None):
            raise HTTPException(404, detail='Dispositivo no encontrado.')
        return entidad.publica()

    @staticmethod
    def consultar_por_administrador(datos, db, responsable):
        consulta = DispositivoConsultaAdministrador.model_validate(datos)
        if consulta.id_pub_administrador != responsable.id_pub and not responsable.fila.es_master:
            raise HTTPException(403, detail='Solo puedes consultar tus dispositivos.')
        repo = RepositorioIdentidades(db)
        admin = repo.por_id('administrador', consulta.id_pub_administrador)
        if admin is None:
            raise HTTPException(404, detail='Administrador no encontrado.')
        privados = list(db.scalars(select(DispositivoRegistrado.id_priv_dispositivo).where(
            DispositivoRegistrado.id_priv_admin == admin.id_priv)))
        return [e.publica() for e in repo.listar('dispositivo') if e.id_priv in privados]

    def registrar(self, datos, db, responsable):
        from controllers.registro_controller import RegistroEntidades
        from schemas.identidad import RegistroDispositivo
        registro = datos if isinstance(datos, RegistroDispositivo) else RegistroDispositivo.model_validate(datos)
        return RegistroEntidades.dispositivo(registro, db, responsable)

    def cambiar_estado(self, id_pub, activo, db, responsable):
        if responsable.tipo != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        destino = RepositorioIdentidades(db).por_id('dispositivo', id_pub)
        if destino is None or (not responsable.fila.es_master and db.get(
                DispositivoRegistrado, (responsable.id_priv, destino.id_priv)) is None):
            raise HTTPException(404, detail='Dispositivo no encontrado.')
        if activo and not destino.llave:
            Confianza(db).establecer(destino, responsable)
        else:
            destino.fila.activo = int(activo)
            db.commit()
        if not activo:
            Confianza.invalidar(destino)
        return {'id_pub': destino.id_pub, 'activo': bool(destino.fila.activo)}

    def listar(self, db):
        return [entidad.publica() for entidad in RepositorioIdentidades(db).listar('dispositivo')]


    def actualizar(self, id_pub, datos, db, responsable):
        # Reutiliza la consulta autorizada y actualiza solo nombre/tipo en la tabla existente.
        self.consultar_por_id({'id_pub': id_pub}, db, responsable)
        cambio = DispositivoActualizar.model_validate({k: v for k, v in datos.items() if k != 'id_pub'})
        entidad = RepositorioIdentidades(db).por_id('dispositivo', id_pub)
        llave = Confianza.llave(entidad)
        for campo, valor in cambio.model_dump(exclude_none=True).items():
            setattr(entidad.info, campo, valor)
        Confianza(db).resellar(entidad, llave)
        db.commit()
        return entidad.publica()
