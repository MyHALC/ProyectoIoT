"""Fotos de perfil guardadas en el servidor del backend general.

Carpeta configurable con FOTOS_DIR en src/.env (por defecto ProyectoIoT_Backend/datos/fotos_perfil).
Cada cuenta tiene como máximo una foto, nombrada por su tipo e ID público.
"""
import base64
import os
import secrets
from pathlib import Path

MAX_FOTO = 2 * 1024 * 1024
TIPOS = {'jpg': 'image/jpeg', 'png': 'image/png', 'webp': 'image/webp'}


class Fotos:
    @staticmethod
    def carpeta():
        base = os.getenv('FOTOS_DIR', '').strip()
        return Path(base) if base else Path(__file__).resolve().parents[2] / 'datos' / 'fotos_perfil'

    @staticmethod
    def detectar(contenido):
        if contenido.startswith(b'\xff\xd8\xff'):
            return 'jpg'
        if contenido.startswith(b'\x89PNG\r\n\x1a\n'):
            return 'png'
        if contenido[:4] == b'RIFF' and contenido[8:12] == b'WEBP':
            return 'webp'
        return None

    @classmethod
    def _prefijo(cls, entidad):
        return f'{entidad.tipo}_{int(entidad.id_pub)}.'

    @classmethod
    def buscar(cls, entidad):
        carpeta = cls.carpeta()
        if not carpeta.is_dir():
            return None
        for extension in TIPOS:
            ruta = carpeta / (cls._prefijo(entidad) + extension)
            if ruta.is_file():
                return ruta
        return None

    @classmethod
    def version(cls, entidad):
        """Identificador que cambia con cada foto nueva; None si la cuenta no tiene foto."""
        ruta = cls.buscar(entidad)
        return f'{ruta.stat().st_mtime_ns:x}' if ruta else None

    @classmethod
    def guardar(cls, entidad, contenido):
        if not contenido or len(contenido) > MAX_FOTO:
            raise ValueError('La imagen no debe pasar de 2 MB.')
        extension = cls.detectar(contenido)
        if extension is None:
            raise ValueError('Usa una imagen JPG, PNG o WebP.')
        carpeta = cls.carpeta()
        carpeta.mkdir(parents=True, exist_ok=True)
        destino = carpeta / (cls._prefijo(entidad) + extension)
        temporal = carpeta / f'.{secrets.token_hex(8)}.tmp'
        temporal.write_bytes(contenido)
        cls.eliminar(entidad)
        os.replace(temporal, destino)
        return cls.version(entidad)

    @classmethod
    def eliminar(cls, entidad):
        for extension in TIPOS:
            (cls.carpeta() / (cls._prefijo(entidad) + extension)).unlink(missing_ok=True)

    @classmethod
    def leer(cls, entidad):
        ruta = cls.buscar(entidad)
        if ruta is None:
            return None
        return {'tipo': TIPOS[ruta.suffix[1:]], 'version': cls.version(entidad),
                'contenido': base64.b64encode(ruta.read_bytes()).decode('ascii')}
