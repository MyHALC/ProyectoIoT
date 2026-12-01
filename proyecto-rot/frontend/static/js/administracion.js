// BUSQUEDA DE USUARIOS

const buscador = document.getElementById('buscarUsuario');
const tabla = document.getElementById('tablaUsuarios');

if (buscador && tabla) {
    buscador.addEventListener('input', function () {
        const texto = this.value.toLowerCase();
        const filas = tabla.querySelectorAll('tr');

        filas.forEach(function (fila) {
            const contenido = fila.textContent.toLowerCase();
            fila.style.display = contenido.includes(texto) ? '' : 'none';
        });
    });
}

// FUNCION GENERAL PARA LOS MODALES (la contraseña provisional la genera el servidor)

function configurarModal(configuracion) {
    const modal = document.getElementById(configuracion.modal);
    if (!modal) {
        return;
    }

    document.querySelectorAll(configuracion.abrir).forEach(boton => {
        boton.addEventListener('click', evento => {
            evento.preventDefault();
            modal.style.display = 'flex';
        });
    });

    function cerrarFormulario() {
        modal.style.display = 'none';
    }

    [configuracion.cerrar, configuracion.cancelar].forEach(id => {
        const boton = document.getElementById(id);
        if (boton) {
            boton.addEventListener('click', cerrarFormulario);
        }
    });

    modal.addEventListener('click', evento => {
        if (evento.target === modal) {
            cerrarFormulario();
        }
    });
}

configurarModal({
    modal: 'modalRegistro',
    abrir: '.abrir-formulario',
    cerrar: 'cerrarFormulario',
    cancelar: 'cancelarFormulario'
});

configurarModal({
    modal: 'modalRegistroAdministrador',
    abrir: '.abrir-formulario-administrador',
    cerrar: 'cerrarFormularioAdministrador',
    cancelar: 'cancelarFormularioAdministrador'
});

// COPIAR LA CONTRASEÑA PROVISIONAL RECIÉN CREADA

const botonCopiarProvisional = document.getElementById('copiarProvisional');
const valorProvisional = document.getElementById('valorProvisional');

if (botonCopiarProvisional && valorProvisional) {
    botonCopiarProvisional.addEventListener('click', async () => {
        try {
            await navigator.clipboard.writeText(valorProvisional.textContent.trim());
            alert('Contraseña provisional copiada.');
        } catch (error) {
            alert('No fue posible copiarla. Puedes seleccionarla manualmente.');
        }
    });
}

// CONFIGURAR MODAL DE DISPOSITIVOS

const modalDispositivo = document.getElementById(
    'modalRegistroDispositivo'
);

const botonAbrirDispositivo = document.getElementById(
    'abrirRegistroDispositivo'
);

const botonCancelarDispositivo = document.getElementById(
    'cancelarFormularioDispositivo'
);

if (modalDispositivo && botonAbrirDispositivo) {

    botonAbrirDispositivo.addEventListener('click', evento => {
        evento.preventDefault();
        modalDispositivo.style.display = 'flex';
    });

    function cerrarModalDispositivo() {
        modalDispositivo.style.display = 'none';
    }

    if (botonCancelarDispositivo) {
        botonCancelarDispositivo.addEventListener(
            'click',
            cerrarModalDispositivo
        );
    }

    modalDispositivo.addEventListener('click', evento => {
        if (evento.target === modalDispositivo) {
            cerrarModalDispositivo();
        }
    });
}

// CAMBIO ENTRE CUENTAS Y DISPOSITIVOS

const cardDispositivos = document.getElementById('cardDispositivos');
const vistaCuentas = document.getElementById('vistaCuentas');
const vistaDispositivos = document.getElementById('vistaDispositivos');
const volverCuentas = document.getElementById('volverCuentas');

function mostrarDispositivos() {
    if (!vistaCuentas || !vistaDispositivos) return;

    vistaCuentas.style.display = 'none';
    vistaDispositivos.style.display = 'block';
}

function mostrarCuentas() {
    if (!vistaCuentas || !vistaDispositivos) return;

    vistaDispositivos.style.display = 'none';
    vistaCuentas.style.display = 'block';
}

if (cardDispositivos) {
    cardDispositivos.addEventListener('click', mostrarDispositivos);

    cardDispositivos.addEventListener('keydown', evento => {
        if (evento.key === 'Enter' || evento.key === ' ') {
            evento.preventDefault();
            mostrarDispositivos();
        }
    });
}

if (volverCuentas) {
    volverCuentas.addEventListener('click', mostrarCuentas);
}

// Búsqueda de dispositivos
const buscarDispositivo = document.getElementById('buscarDispositivo');
const tablaDispositivos = document.getElementById('tablaDispositivos');

if (buscarDispositivo && tablaDispositivos) {
    buscarDispositivo.addEventListener('input', () => {
        const filtro = buscarDispositivo.value.toLowerCase();

        tablaDispositivos.querySelectorAll('tr').forEach(fila => {
            fila.style.display = fila.textContent.toLowerCase().includes(filtro)
                ? ''
                : 'none';
        });
    });
}