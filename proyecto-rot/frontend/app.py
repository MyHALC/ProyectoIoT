import os
import secrets
from datetime import timedelta
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from cliente_iot.cliente import ClienteBackend


class WebController:
    def __init__(self, app, cliente=None):
        self.cliente = cliente if cliente is not None else ClienteBackend()
        app.jinja_env.globals['csrf_token'] = self.csrf_token
        app.before_request(self.comprobar_formulario)
        app.after_request(self.evitar_cache)
        for regla, endpoint, vista, metodos in (
            ('/', 'inicio', self.inicio, ('GET', 'POST')),
            ('/admin', 'acceso_admin', self.acceso_admin, ('GET', 'POST')),
            ('/registro', 'registro', self.registro, ('GET', 'POST')),
            ('/registro-administrador', 'registro_administrador', self.registro_administrador, ('POST',)),
            ('/registro-dispositivo', 'registro_dispositivo', self.registro_dispositivo, ('POST',)),
            ('/cambiar-contrasena', 'cambiar_contrasena', self.cambiar_contrasena, ('GET', 'POST')),
            ('/bienvenida', 'bienvenida', self.bienvenida, ('GET',)),
            ('/admin/bienvenida', 'bienvenida_admin', self.bienvenida_admin, ('GET',)),
            ('/salir', 'salir', self.salir, ('POST',)),
        ):
            app.add_url_rule(regla, endpoint, vista, methods=metodos)

    @staticmethod
    def csrf_token():
        if 'csrf' not in session:
            session['csrf'] = secrets.token_urlsafe(24)
        return session['csrf']

    @staticmethod
    def comprobar_formulario():
        if request.method == 'POST' and (not session.get('csrf') or not secrets.compare_digest(
                session['csrf'].encode(), request.form.get('csrf_token', '').encode())):
            abort(400, description='Recarga la página para volver a enviar el formulario.')

    @staticmethod
    def evitar_cache(respuesta):
        respuesta.headers['Cache-Control'] = 'no-store'
        return respuesta

    @staticmethod
    def destino_inicial():
        if session['token'].get('cambio_pendiente'):
            return url_for('cambiar_contrasena')
        return url_for('bienvenida_admin' if session.get('administrador') else 'bienvenida')

    @staticmethod
    def debe_cambiar():
        return bool(session.get('token') and session['token'].get('cambio_pendiente'))

    def inicio(self):
        return self.login(False)

    def acceso_admin(self):
        return self.login(True)

    def login(self, administrador):
        if session.get('token'):
            return redirect(self.destino_inicial())
        mensaje, usuario = '', ''
        if request.method == 'POST':
            usuario = request.form.get('usuario', '').strip()
            contrasena = request.form.get('contrasena', '')
            if not usuario or not contrasena:
                mensaje = 'Escribe tu correo o usuario y contraseña.'
            else:
                correcto, resultado = self.cliente.iniciar('administrador' if administrador else 'usuario', usuario, contrasena)
                if correcto:
                    session.clear()
                    session.update(token=resultado, administrador=administrador)
                    session.permanent = True
                    return redirect(self.destino_inicial())
                mensaje = resultado
        return render_template('index.html', mensaje=mensaje, usuario=usuario, administrador=administrador)

    #Cambio Johana
    def registro(self):
        if not session.get('token') or not session.get('administrador'):
            return redirect(url_for('acceso_admin'))
        if self.debe_cambiar():
            return redirect(url_for('cambiar_contrasena'))

        if request.method == 'POST':
            datos = {
                campo: request.form.get(campo, '').strip()
                for campo in ('nombre', 'apellido', 'correo')
            }

            if not all(datos.values()):
                flash('Completa todos los campos.', 'error')

            else:
                correcto, resultado = self.cliente.comunicar(
                    session['token'],
                    'registrar_usuario',
                    datos
                )

                if correcto:
                    flash('Usuario registrado correctamente.', 'success')
                    # La provisional se muestra una sola vez y no se guarda en la cookie.
                    return self.panel_admin(provisional={
                        'cuenta': f"{datos['nombre']} {datos['apellido']}",
                        'correo': datos['correo'],
                        'contrasena': resultado.get('contrasena_provisional', ''),
                    })
                flash(str(resultado), 'error')

        return redirect(url_for('bienvenida_admin'))

    ##
    def registro_administrador(self):
        if not session.get('token') or not session.get('administrador'):
            return redirect(url_for('acceso_admin'))
        if self.debe_cambiar():
            return redirect(url_for('cambiar_contrasena'))

        correcto, perfil = self.cliente.comunicar(
            session['token'], 'perfil'
        )

        if not correcto:
            session.clear()
            flash(str(perfil), 'error')
            return redirect(url_for('acceso_admin'))

        if not perfil.get('es_maestro', False):
            flash('Solo el administrador maestro puede registrar administradores.', 'error')
            return redirect(url_for('bienvenida_admin'))

        datos = {
            campo: request.form.get(campo, '').strip()
            for campo in ('nombre', 'apellido', 'correo')
        }

        if not all(datos.values()):
            flash('Completa todos los campos.', 'error')

        else:
            correcto, resultado = self.cliente.comunicar(
                session['token'],
                'registrar_administrador',
                datos
            )

            if correcto:
                flash('Administrador registrado correctamente.', 'success')
                return self.panel_admin(provisional={
                    'cuenta': f"{datos['nombre']} {datos['apellido']}",
                    'correo': datos['correo'],
                    'contrasena': resultado.get('contrasena_provisional', ''),
                })
            flash(str(resultado), 'error')

        return redirect(url_for('bienvenida_admin'))

    ##
    def registro_dispositivo(self):
        if not session.get('token') or not session.get('administrador'):
            return redirect(url_for('acceso_admin'))
        if self.debe_cambiar():
            return redirect(url_for('cambiar_contrasena'))

        datos = {
            campo: request.form.get(campo, '').strip()
            for campo in ('nombre', 'tipo_disp')
        }

        if not all(datos.values()):
            flash('Completa todos los campos del dispositivo.', 'error')
        else:
            correcto, resultado = self.cliente.comunicar(
                session['token'],
                'registrar_dispositivo',
                datos
            )

            if correcto:
                flash('Dispositivo registrado correctamente.', 'success')
            else:
                flash(str(resultado), 'error')

        return redirect(url_for('bienvenida_admin'))

    def bienvenida(self):
        if not session.get('token') or session.get('administrador'):
            return redirect(url_for('inicio'))
        if self.debe_cambiar():
            return redirect(url_for('cambiar_contrasena'))
        correcto, perfil = self.cliente.comunicar(session['token'], 'perfil')
        if not correcto:
            session.clear()
            flash(perfil)
            return redirect(url_for('inicio'))
        return render_template('bienvenida.html', usuario=f"{perfil['nombre']} {perfil['apellido']}".strip())

    def bienvenida_admin(self):
        return self.panel_admin()

    def panel_admin(self, provisional=None):
        if not session.get('token') or not session.get('administrador'):
            return redirect(url_for('acceso_admin'))
        if self.debe_cambiar():
            return redirect(url_for('cambiar_contrasena'))

        correcto, perfil = self.cliente.comunicar(
            session['token'], 'perfil'
        )

        if not correcto:
            session.clear()
            flash(perfil)
            return redirect(url_for('acceso_admin'))

        correcto_usuarios, usuarios = self.cliente.comunicar(
            session['token'], 'usuarios'
        )

        administradores = []

        print("DIAGNÓSTICO DASHBOARD")
        print("Perfil:", perfil)
        print("Es maestro:", perfil.get('es_maestro', False))
        print("Consulta de usuarios:", correcto_usuarios)

        if perfil.get('es_maestro', False):
            correcto_admins, administradores = self.cliente.comunicar(
                session['token'], 'administradores'
            )

            print("Consulta de administradores:", correcto_admins)
            print("Administradores recibidos:", administradores)

            if not correcto_admins:
                error_admins = administradores
                administradores = []
                flash(str(error_admins), 'error')

        cuentas = [
            {**cuenta, 'tipo_cuenta': 'Usuario'}
            for cuenta in (usuarios if correcto_usuarios else [])
        ]

        if perfil.get('es_maestro', False):
            cuentas.extend([
                {**cuenta, 'tipo_cuenta': 'Administrador'}
                for cuenta in administradores
            ])

        correcto_dispositivos, dispositivos = self.cliente.comunicar(
            session['token'], 'dispositivos'
        )

        if not correcto_dispositivos:
            dispositivos = []
            flash('No fue posible consultar los dispositivos.', 'error')

        return render_template(
            'administracion.html',
            perfil=perfil,
            usuarios=usuarios if correcto_usuarios else [],
            administradores=administradores,
            cuentas=cuentas,
            dispositivos=dispositivos,
            total_dispositivos=len(dispositivos),
            mensaje='' if correcto_usuarios else usuarios,
            es_maestro=perfil.get('es_maestro', False),
            provisional=provisional,
        )

    def cambiar_contrasena(self):
        if not session.get('token'):
            return redirect(url_for('inicio'))
        administrador = bool(session.get('administrador'))
        mensaje = ''
        if request.method == 'POST':
            actual = request.form.get('actual', '')
            nueva = request.form.get('nueva', '')
            if not actual or not nueva:
                mensaje = 'Completa todos los campos.'
            elif len(nueva) < 8:
                mensaje = 'La nueva contraseña debe tener al menos 8 caracteres.'
            elif nueva != request.form.get('confirmar', ''):
                mensaje = 'Las contraseñas nuevas no coinciden.'
            else:
                correcto, resultado = self.cliente.comunicar(
                    session['token'], 'cambiar_contrasena',
                    {'contrasena_actual': actual, 'contrasena_nueva': nueva})
                if correcto:
                    # El backend cierra la sesión: hay que iniciar de nuevo.
                    session.clear()
                    flash('Contraseña actualizada. Inicia sesión con la nueva.')
                    return redirect(url_for('acceso_admin' if administrador else 'inicio'))
                mensaje = str(resultado)
                if 'Sesión inválida' in mensaje:
                    session.clear()
                    flash(mensaje)
                    return redirect(url_for('acceso_admin' if administrador else 'inicio'))
        return render_template('cambiar_contrasena.html', mensaje=mensaje,
                               obligatorio=self.debe_cambiar())

    def salir(self):
        if session.get('token'):
            self.cliente.comunicar(session['token'], 'salir')
        session.clear()
        return redirect(url_for('inicio'))


class AplicacionWeb:
    def __init__(self):
        self.app = Flask(__name__)
        self.app.secret_key = secrets.token_hex(32)
        self.app.config.update(SESSION_COOKIE_SAMESITE='Lax', PERMANENT_SESSION_LIFETIME=timedelta(minutes=30))
        self.controller = WebController(self.app)

    def ejecutar(self):
        self.app.run(host='127.0.0.1', port=int(os.getenv('FRONTEND_PORT', '5000')))


web = AplicacionWeb()
app = web.app

if __name__ == '__main__':
    web.ejecutar()
