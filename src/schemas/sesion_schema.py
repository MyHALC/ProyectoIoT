# Contenido JSON de una petición de sesión, después de descifrarla.
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class PeticionSesion(BaseModel):
    # Rechaza campos desconocidos y conversiones automáticas de tipos.
    model_config = ConfigDict(extra='forbid', strict=True)

    # Operación solicitada; el contador creciente detecta reenvíos sin guardar cada ID.
    # Limita los nombres de acción; el controlador comprueba sus permisos.
    accion: Literal['perfil', 'usuarios', 'eco', 'salir', 'sesion_actual',
                    'registrar_dispositivo', 'registrar_administrador',
                    'dispositivos', 'consultar_dispositivos', 'registrar_lectura', 'ultima_lectura',
                    'consultar_instalacion', 'actualizar_instalacion', 'administradores',
                    'perfil_administrador', 'actualizar_perfil', 'estado_administrador',
                    'contrasena_inicial', 'cambiar_contrasena', 'usuario_por_correo',
                    'administrador_por_correo', 'dispositivo_por_id', 'dispositivos_por_admin',
                    'registrar_usuario', 'estado_usuario', 'estado_dispositivo',
                    'subir_foto', 'eliminar_foto', 'obtener_foto', 'registrar_aplicacion',
                    'actualizar_perfil_usuario', 'consumo_info_disp', 'perfil_usuario',
                    'contrasena_usuario', 'cambiar_foto_usuario', 'borrar_foto_usuario',
                    'cambiar_foto_administrador', 'borrar_foto_administrador',
                    'sesion_usuario', 'cerrar_sesion_usuario', 'monitorear_dispositivos_usuario',
                    'actualizar_dispositivo', 'historial_lecturas', 'resumen_lecturas',
                    'alertas_lecturas', 'consumo_lecturas',
                    # Asignación de dispositivos ya registrados (asignaciones_controller).
                    'asignar_dispositivo', 'asignaciones_dispositivo',
                    # Dispositivos asignados al usuario de la sesión (tengan o no lecturas).
                    'dispositivos_usuario']
    # Recibe los parámetros particulares de la operación.
    datos: dict = Field(default_factory=dict)
    # Número creciente que Redis compara con el último aceptado para esta sesión.
    contador_peticion: int = Field(ge=1, le=9223372036854775807)
    # Recibe la hora de emisión en segundos para comprobar su antigüedad.
    emitida: int

    # Contexto que debe coincidir con la sesión y el servidor.
    # Exige el formato del ID de sesión que genera el servidor.
    id_sesion: str = Field(pattern=r'^[A-Za-z0-9_-]{43}$')
    # Identifica públicamente al cliente vinculado a la sesión.
    id_cliente: int = Field(ge=1, le=4294967295)
    # Distingue los tres tipos de cliente admitidos.
    tipo: Literal['usuario', 'administrador', 'dispositivo', 'aplicacion']
    # Debe coincidir con el servidor configurado en el backend.
    servidor: str
    # Distingue la comunicación de los mensajes de login y entrega.
    proposito: Literal['comunicacion']
    # Impide tratar una respuesta cifrada como una nueva petición.
    direccion: Literal['peticion']
