import base64
import os
import re
import secrets

from io import BytesIO
from pathlib import Path

from PIL import Image, ImageOps, UnidentifiedImageError


MAX_FOTO = 2 * 1024 * 1024
MAX_PIXELES = 16_000_000
DIMENSION_MAXIMA = 512


class Fotos:

    CARPETAS = {
        'usuario': 'usuarios',
        'administrador': 'administradores'
    }

    # ============================
    # CARPETA PRINCIPAL
    # ============================

    @staticmethod
    def carpeta():

        proyecto = Path(__file__).resolve().parents[2]

        base = os.getenv('FOTOS_DIR', '').strip()

        if base:
            ruta = Path(base)
            return ruta if ruta.is_absolute() else proyecto / ruta

        return proyecto / 'datos' / 'fotos_perfil'

    # ============================
    # VALIDAR REFERENCIA
    # ============================

    @classmethod
    def _ruta(cls, entidad, referencia):

        carpeta = cls.CARPETAS.get(entidad.tipo)

        if carpeta is None or not isinstance(referencia, str):
            return None

        patron = (
            rf'{carpeta}/{int(entidad.id_pub)}'
            rf'-[0-9a-f]{{16}}\.jpeg'
        )

        if not re.fullmatch(patron, referencia):
            return None

        return cls.carpeta() / referencia

    # ============================
    # VALIDAR Y CONVERTIR IMAGEN
    # ============================

    @staticmethod
    def convertir(contenido):

        if not contenido or len(contenido) > MAX_FOTO:
            raise ValueError(
                'La imagen no debe pasar de 2 MB.'
            )

        try:

            with Image.open(
                BytesIO(contenido),
                formats=['JPEG', 'PNG', 'WEBP']
            ) as imagen:

                if imagen.width * imagen.height > MAX_PIXELES:
                    raise ValueError(
                        'Las dimensiones de la imagen son demasiado grandes.'
                    )

                if getattr(imagen, 'n_frames', 1) > 1:
                    raise ValueError(
                        'No se permiten imágenes animadas.'
                    )

                imagen.load()

                imagen = ImageOps.exif_transpose(imagen)

                imagen.thumbnail(
                    (DIMENSION_MAXIMA, DIMENSION_MAXIMA),
                    Image.Resampling.LANCZOS
                )

                rgba = imagen.convert('RGBA')

                # Fondo blanco para imágenes transparentes.
                resultado = Image.new(
                    'RGB',
                    rgba.size,
                    'white'
                )

                resultado.paste(
                    rgba,
                    mask=rgba.getchannel('A')
                )

                salida = BytesIO()

                resultado.save(
                    salida,
                    format='JPEG',
                    quality=85,
                    optimize=True
                )

                return salida.getvalue()

        except (
            UnidentifiedImageError,
            Image.DecompressionBombError,
            OSError
        ):
            raise ValueError(
                'Usa una imagen JPG, PNG o WebP válida.'
            ) from None

    # ============================
    # BUSCAR FOTOGRAFIA
    # ============================

    @classmethod
    def buscar(cls, entidad):

        referencia = getattr(
            entidad.fila,
            'foto_perfil',
            None
        )

        ruta = cls._ruta(entidad, referencia)

        if ruta is None or not ruta.is_file():
            return None

        return ruta

    # ============================
    # VERSION DE LA FOTOGRAFIA
    # ============================

    @classmethod
    def version(cls, entidad):

        ruta = cls.buscar(entidad)

        if ruta is None:
            return None

        return ruta.stem.rsplit('-', 1)[-1]

    # ============================
    # GUARDAR FOTOGRAFIA
    # ============================

    @classmethod
    def guardar(cls, entidad, contenido):

        carpeta = cls.CARPETAS.get(entidad.tipo)

        if carpeta is None:
            raise ValueError(
                'Esta identidad no admite fotografías.'
            )

        imagen = cls.convertir(contenido)

        version = secrets.token_hex(8)

        referencia = (
            f'{carpeta}/'
            f'{int(entidad.id_pub)}-{version}.jpeg'
        )

        destino = cls._ruta(entidad, referencia)

        destino.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temporal = destino.with_suffix('.tmp')

        try:

            temporal.write_bytes(imagen)

            os.replace(
                temporal,
                destino
            )

        finally:

            temporal.unlink(missing_ok=True)

        return referencia

    # ============================
    # ELIMINAR ARCHIVO
    # ============================

    @classmethod
    def eliminar(cls, entidad, referencia):

        ruta = cls._ruta(entidad, referencia)

        if ruta is not None:
            ruta.unlink(missing_ok=True)

    # ============================
    # LEER FOTOGRAFIA
    # ============================

    @classmethod
    def leer(cls, entidad):

        ruta = cls.buscar(entidad)

        if ruta is None:
            return None

        try:

            contenido = ruta.read_bytes()

        except FileNotFoundError:

            return None

        return {
            'tipo': 'image/jpeg',
            'version': ruta.stem.rsplit('-', 1)[-1],
            'contenido': base64.b64encode(
                contenido
            ).decode('ascii')
        }