-- Estructura de iot2 sin cuentas ni datos. No contiene INSERT ni DROP.

-- Importar únicamente en una base nueva. No modifica el servidor al exportarse.

CREATE DATABASE IF NOT EXISTS `iot2` CHARACTER SET utf8mb4;

USE `iot2`;

SET FOREIGN_KEY_CHECKS=0;

CREATE TABLE `administradores` (
  `id_priv` int(10) unsigned NOT NULL,
  `id_pub` int(10) unsigned NOT NULL,
  `usuario` varchar(30) NOT NULL,
  `activo` tinyint(1) NOT NULL DEFAULT 0,
  `fecha_registro` timestamp NOT NULL DEFAULT current_timestamp(),
  `es_master` tinyint(1) NOT NULL DEFAULT 0,
  `foto_perfil` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `id_pub` (`id_pub`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `administradores_nombres` (
  `id_priv` int(10) unsigned NOT NULL,
  `nombre` varchar(30) NOT NULL,
  `apellido` varchar(50) NOT NULL,
  PRIMARY KEY (`id_priv`),
  CONSTRAINT `fk_adm_nombres_admin` FOREIGN KEY (`id_priv`) REFERENCES `administradores` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `contrasenas` (
  `id_priv` int(10) unsigned NOT NULL AUTO_INCREMENT,
  `id_priv_usuario` int(10) unsigned DEFAULT NULL,
  `id_priv_admin` int(10) unsigned DEFAULT NULL,
  `contrasena` varchar(255) NOT NULL,
  `contra_cambiada` int(11) NOT NULL DEFAULT 0,
  `llave_hmac_cifrada` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `uq_contrasenas_usuario` (`id_priv_usuario`),
  UNIQUE KEY `uq_contrasenas_admin` (`id_priv_admin`),
  CONSTRAINT `fk_contrasenas_admin` FOREIGN KEY (`id_priv_admin`) REFERENCES `administradores` (`id_priv`) ON DELETE CASCADE,
  CONSTRAINT `fk_contrasenas_usuario` FOREIGN KEY (`id_priv_usuario`) REFERENCES `usuarios` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `correos` (
  `id_priv` int(10) unsigned NOT NULL AUTO_INCREMENT,
  `id_priv_usuario` int(10) unsigned DEFAULT NULL,
  `id_priv_admin` int(10) unsigned DEFAULT NULL,
  `correo` varchar(254) NOT NULL,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `uq_correos_correo` (`correo`),
  UNIQUE KEY `uq_correos_usuario` (`id_priv_usuario`),
  UNIQUE KEY `uq_correos_admin` (`id_priv_admin`),
  CONSTRAINT `fk_correos_admin` FOREIGN KEY (`id_priv_admin`) REFERENCES `administradores` (`id_priv`) ON DELETE CASCADE,
  CONSTRAINT `fk_correos_usuario` FOREIGN KEY (`id_priv_usuario`) REFERENCES `usuarios` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `dispositivos` (
  `id_priv` int(10) unsigned NOT NULL,
  `id_pub` int(10) unsigned NOT NULL,
  `activo` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `id_pub` (`id_pub`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `dispositivos_info` (
  `id_priv` int(10) unsigned NOT NULL,
  `nombre` varchar(30) NOT NULL,
  `tipo_disp` varchar(30) NOT NULL,
  PRIMARY KEY (`id_priv`),
  CONSTRAINT `fk_disp_info_identidad` FOREIGN KEY (`id_priv`) REFERENCES `dispositivos` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `dispositivos_registrados` (
  `id_priv_admin` int(10) unsigned NOT NULL,
  `id_priv_dispositivo` int(10) unsigned NOT NULL,
  `fecha_registro` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id_priv_admin`,`id_priv_dispositivo`),
  KEY `fk_registro_dispositivo` (`id_priv_dispositivo`),
  CONSTRAINT `fk_registro_admin` FOREIGN KEY (`id_priv_admin`) REFERENCES `administradores` (`id_priv`) ON DELETE CASCADE,
  CONSTRAINT `fk_registro_dispositivo` FOREIGN KEY (`id_priv_dispositivo`) REFERENCES `dispositivos` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `dispositivos_seguridad` (
  `id_priv` int(10) unsigned NOT NULL,
  `llave_hmac_cifrada` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id_priv`),
  CONSTRAINT `fk_disp_seguridad_identidad` FOREIGN KEY (`id_priv`) REFERENCES `dispositivos` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `instalacion` (
  `id_install` tinyint(3) unsigned NOT NULL DEFAULT 1,
  `instalacion_asegurada` tinyint(1) NOT NULL DEFAULT 0,
  `id_priv_admin_master` int(10) unsigned NOT NULL,
  `fecha_actualizacion` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id_install`),
  KEY `fk_instalacion_admin_master` (`id_priv_admin_master`),
  CONSTRAINT `fk_instalacion_admin_master` FOREIGN KEY (`id_priv_admin_master`) REFERENCES `administradores` (`id_priv`),
  CONSTRAINT `chk_instalacion_fila_unica` CHECK (`id_install` = 1),
  CONSTRAINT `chk_instalacion_asegurada` CHECK (`instalacion_asegurada` in (0,1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `usuarios` (
  `id_priv` int(10) unsigned NOT NULL,
  `id_pub` int(10) unsigned NOT NULL,
  `usuario` varchar(30) NOT NULL,
  `activo` tinyint(1) NOT NULL DEFAULT 0,
  `fecha_registro` timestamp NOT NULL DEFAULT current_timestamp(),
  `foto_perfil` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `id_pub` (`id_pub`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `usuarios_nombres` (
  `id_priv` int(10) unsigned NOT NULL,
  `nombre` varchar(30) NOT NULL,
  `apellido` varchar(50) NOT NULL,
  PRIMARY KEY (`id_priv`),
  CONSTRAINT `fk_usu_nombres_usuarios` FOREIGN KEY (`id_priv`) REFERENCES `usuarios` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `usuarios_dispositivos` (
  `id_priv_usuario` int(10) unsigned NOT NULL,
  `id_priv_dispositivo` int(10) unsigned NOT NULL,
  `fecha_asignacion` timestamp NULL DEFAULT current_timestamp(),
  `activo` tinyint(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (`id_priv_usuario`,`id_priv_dispositivo`),
  KEY `fk_usuario_dispositivo_dispositivo` (`id_priv_dispositivo`),
  CONSTRAINT `fk_usuario_dispositivo_usuario` FOREIGN KEY (`id_priv_usuario`) REFERENCES `usuarios` (`id_priv`) ON DELETE CASCADE,
  CONSTRAINT `fk_usuario_dispositivo_dispositivo` FOREIGN KEY (`id_priv_dispositivo`) REFERENCES `dispositivos` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Dispositivos asignados a administradores distintos del que los registró.
CREATE TABLE IF NOT EXISTS `administradores_dispositivos` (
  `id_priv_admin` int(10) unsigned NOT NULL,
  `id_priv_dispositivo` int(10) unsigned NOT NULL,
  `fecha_asignacion` timestamp NULL DEFAULT current_timestamp(),
  `activo` tinyint(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (`id_priv_admin`,`id_priv_dispositivo`),
  KEY `fk_admin_dispositivo_dispositivo` (`id_priv_dispositivo`),
  CONSTRAINT `fk_admin_dispositivo_admin` FOREIGN KEY (`id_priv_admin`) REFERENCES `administradores` (`id_priv`) ON DELETE CASCADE,
  CONSTRAINT `fk_admin_dispositivo_dispositivo` FOREIGN KEY (`id_priv_dispositivo`) REFERENCES `dispositivos` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Aplicaciones (frontends): solo el administrador máster las registra.
CREATE TABLE `aplicaciones` (
  `id_priv` int(10) unsigned NOT NULL,
  `id_pub` int(10) unsigned NOT NULL,
  `activo` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `id_pub` (`id_pub`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `aplicaciones_info` (
  `id_priv` int(10) unsigned NOT NULL,
  `nombre` varchar(50) NOT NULL,
  `tipo_app` varchar(20) NOT NULL,
  `origen_cors` varchar(150) DEFAULT NULL,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `origen_cors` (`origen_cors`),
  CONSTRAINT `fk_app_info` FOREIGN KEY (`id_priv`) REFERENCES `aplicaciones` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `aplicaciones_registradas` (
  `id_priv_admin` int(10) unsigned NOT NULL,
  `id_priv_aplicacion` int(10) unsigned NOT NULL,
  `fecha_registro` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id_priv_admin`,`id_priv_aplicacion`),
  UNIQUE KEY `id_priv_aplicacion` (`id_priv_aplicacion`),
  CONSTRAINT `fk_app_reg_admin` FOREIGN KEY (`id_priv_admin`) REFERENCES `administradores` (`id_priv`) ON DELETE RESTRICT,
  CONSTRAINT `fk_app_reg_app` FOREIGN KEY (`id_priv_aplicacion`) REFERENCES `aplicaciones` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `aplicaciones_seguridad` (
  `id_priv` int(10) unsigned NOT NULL,
  `llave_hmac_cifrada` varchar(255) NOT NULL,
  PRIMARY KEY (`id_priv`),
  CONSTRAINT `fk_app_seguridad` FOREIGN KEY (`id_priv`) REFERENCES `aplicaciones` (`id_priv`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET FOREIGN_KEY_CHECKS=1;
