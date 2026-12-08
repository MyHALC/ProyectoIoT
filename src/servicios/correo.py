#Envío de credenciales por correo desde el backend general (Gmail, SMTP con SSL).
#Las credenciales se leen del .env de la raíz: CORREO_REMITENTE y CORREO_CLAVE_APP
#(clave de aplicación de 16 caracteres de Google). Opcionales: CORREO_SMTP_HOST y
#CORREO_SMTP_PUERTO. Si no están configuradas no se envía nada y la cuenta se crea igual.

Las credenciales se leen del .env de la raíz: CORREO_REMITENTE y CORREO_CLAVE_APP
(clave de aplicación de 16 caracteres de Google). Opcionales: CORREO_SMTP_HOST y
CORREO_SMTP_PUERTO. Si no están configuradas no se envía nada y la cuenta se crea igual.
"""
import logging
import os
import smtplib
from email.message import EmailMessage

from seguridad.auditoria import Auditoria

registro = logging.getLogger(__name__)


class Correo:
    @staticmethod
    def configurado():
        return bool(os.getenv('CORREO_REMITENTE', '').strip() and os.getenv('CORREO_CLAVE_APP', '').strip())

    @classmethod
    def enviar_bienvenida(cls, destinatario, nombre, usuario, contrasena_provisional, tipo):
        """Devuelve True si el servidor SMTP aceptó el mensaje."""
        if not cls.configurado():
            registro.warning('Correo no configurado: define CORREO_REMITENTE y CORREO_CLAVE_APP en .env.')
            return False
        remitente = os.getenv('CORREO_REMITENTE').strip()
        mensaje = EmailMessage()
        mensaje['Subject'] = 'Tu cuenta en el sistema IoT'
        mensaje['From'] = remitente
        mensaje['To'] = destinatario
        rol = 'administrador' if tipo == 'administrador' else 'usuario'
        mensaje.set_content(
            f'Hola {nombre},\n\n'
            f'Se creó tu cuenta de {rol} en el sistema IoT.\n\n'
            f'Usuario: {usuario}\n'
            f'Correo: {destinatario}\n'
            f'Contraseña provisional: {contrasena_provisional}\n\n'
            'Ya puedes iniciar sesión con tu usuario o tu correo. En tu primer acceso se te pedirá '
            'cambiar la contraseña provisional por una de al menos 12 caracteres.\n\n'
            'Si no esperabas este mensaje, ignóralo.'
        )
        try:
            host = os.getenv('CORREO_SMTP_HOST', 'smtp.gmail.com')
            puerto = int(os.getenv('CORREO_SMTP_PUERTO', '465'))
            with smtplib.SMTP_SSL(host, puerto, timeout=10) as smtp:
                smtp.login(remitente, os.getenv('CORREO_CLAVE_APP').strip())
                smtp.send_message(mensaje)
            Auditoria.registrar('correo_bienvenida', tipo=tipo, ok=True)
            return True
        except (OSError, smtplib.SMTPException, ValueError) as error:
            # Nunca se registra la contraseña; solo el tipo de error.
            registro.warning('No se pudo enviar el correo de bienvenida: %s', type(error).__name__)
            Auditoria.registrar('correo_bienvenida', tipo=tipo, ok=False)
            return False
