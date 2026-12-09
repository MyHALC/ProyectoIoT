from schemas.dispositivo_schema import DispositivoActualizar, DispositivoConsultaPaginada, DispositivoResponse
from fastapi import HTTPException
from db.mysql.repositorio import RepositorioIdentidades
from seguridad.confianza import Confianza
from sqlalchemy import select
from db.mongodb import registros as registros_mongo
from schemas.registro_iot_schema import RegistroIoTConsulta
from .registros_iot_controller import RegistrosIoTController
from db.mysql.models import Dispositivo, DispositivoInfo, DispositivoRegistrado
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


    @staticmethod
    def consultar(datos, db, responsable):
        # Reutiliza las tablas existentes: esta operación solo consulta datos.
        if responsable.tipo != 'administrador':
            raise HTTPException(403, detail='Se requiere un administrador autorizado.')
        pagina = DispositivoConsultaPaginada.model_validate(datos)
        admin = None if responsable.fila.es_master else responsable
        if pagina.id_pub_administrador is not None:
            if not responsable.fila.es_master and pagina.id_pub_administrador != responsable.id_pub:
                raise HTTPException(403, detail='Solo puedes consultar tus dispositivos.')
            admin = RepositorioIdentidades(db).por_id('administrador', pagina.id_pub_administrador)
            if admin is None:
                raise HTTPException(404, detail='Administrador no encontrado.')

        consulta = select(Dispositivo.id_priv, Dispositivo.id_pub, DispositivoInfo.nombre,
                          DispositivoInfo.tipo_disp, Dispositivo.activo).join(
                              DispositivoInfo, DispositivoInfo.id_priv == Dispositivo.id_priv)
        if admin is not None:
            registrados = select(DispositivoRegistrado.id_priv_dispositivo).where(
                DispositivoRegistrado.id_priv_admin == admin.id_priv)
            consulta = consulta.where(Dispositivo.id_priv.in_(registrados))
        if pagina.id_pub is not None:
            consulta = consulta.where(Dispositivo.id_pub == pagina.id_pub)

        # Orden fijo y una fila adicional para saber si existe otra página.
        filas = db.execute(consulta.order_by(Dispositivo.id_pub).offset(
            pagina.cantidad_a_omitir).limit(pagina.limite + 1)).all()
        dispositivos = []
        for fila in filas[:pagina.limite]:
            dispositivo = DispositivoResponse.model_validate(fila._mapping).model_dump()
            if pagina.incluir_ultima_lectura:
                # La lectura siempre proviene de MongoDB; aquí no se inventan valores.
                try:
                    lectura = registros_mongo.obtener_ultimo_registro(
                        RegistroIoTConsulta(id_priv_dispositivo=fila.id_priv))
                    dispositivo['ultima_lectura'] = RegistrosIoTController.respuesta(lectura, fila.id_pub)
                except HTTPException as error:
                    if error.status_code != 404:
                        raise
                    dispositivo['ultima_lectura'] = None
            dispositivos.append(dispositivo)
        return {'datos': dispositivos, 'limite': pagina.limite,
                'cantidad_a_omitir': pagina.cantidad_a_omitir,
                'hay_mas': len(filas) > pagina.limite}
