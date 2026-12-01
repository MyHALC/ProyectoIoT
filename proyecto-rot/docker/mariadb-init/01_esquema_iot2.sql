-- Carga el esquema iot2 (10 tablas; administradores.es_master con índice único). La base y el usuario los crea docker-compose.

CREATE TABLE IF NOT EXISTS `administradores` (
  `id_priv` int UNSIGNED NOT NULL,
  `id_pub` int UNSIGNED NOT NULL,
  `usuario` varchar(30) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `activo` tinyint(1) NOT NULL DEFAULT '0',
  `fecha_registro` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `es_master` tinyint(1) NOT NULL DEFAULT '0',
  `master_unico` tinyint GENERATED ALWAYS AS (IF(`es_master` = 1, 1, NULL)) STORED,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `id_pub` (`id_pub`),
  UNIQUE KEY `uq_master_unico` (`master_unico`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `administradores_nombres` (
  `id_priv` int UNSIGNED NOT NULL,
  `nombre` varchar(30) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `apellido` varchar(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  PRIMARY KEY (`id_priv`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `contrasenas` (
  `id_priv` int UNSIGNED NOT NULL AUTO_INCREMENT,
  `id_priv_usuario` int UNSIGNED DEFAULT NULL,
  `id_priv_admin` int UNSIGNED DEFAULT NULL,
  `contrasena` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `contra_cambiada` int NOT NULL DEFAULT '0',
  `llave_hmac_cifrada` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `uq_contrasenas_usuario` (`id_priv_usuario`),
  UNIQUE KEY `uq_contrasenas_admin` (`id_priv_admin`)
) ;

CREATE TABLE IF NOT EXISTS `correos` (
  `id_priv` int UNSIGNED NOT NULL AUTO_INCREMENT,
  `id_priv_usuario` int UNSIGNED DEFAULT NULL,
  `id_priv_admin` int UNSIGNED DEFAULT NULL,
  `correo` varchar(254) COLLATE utf8mb4_unicode_ci NOT NULL,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `uq_correos_correo` (`correo`),
  UNIQUE KEY `uq_correos_usuario` (`id_priv_usuario`),
  UNIQUE KEY `uq_correos_admin` (`id_priv_admin`)
) ;

CREATE TABLE IF NOT EXISTS `dispositivos` (
  `id_priv` int UNSIGNED NOT NULL,
  `id_pub` int UNSIGNED NOT NULL,
  `activo` tinyint(1) NOT NULL DEFAULT '0',
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `id_pub` (`id_pub`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `dispositivos_info` (
  `id_priv` int UNSIGNED NOT NULL,
  `nombre` varchar(30) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `tipo_disp` varchar(30) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  PRIMARY KEY (`id_priv`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `dispositivos_registrados` (
  `id_priv_admin` int UNSIGNED NOT NULL,
  `id_priv_dispositivo` int UNSIGNED NOT NULL,
  `fecha_registro` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id_priv_admin`,`id_priv_dispositivo`),
  KEY `fk_registro_dispositivo` (`id_priv_dispositivo`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `dispositivos_seguridad` (
  `id_priv` int UNSIGNED NOT NULL,
  `llave_hmac_cifrada` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  PRIMARY KEY (`id_priv`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `usuarios` (
  `id_priv` int UNSIGNED NOT NULL,
  `id_pub` int UNSIGNED NOT NULL,
  `usuario` varchar(30) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `activo` tinyint(1) NOT NULL DEFAULT '0',
  `fecha_registro` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id_priv`),
  UNIQUE KEY `id_pub` (`id_pub`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `usuarios_nombres` (
  `id_priv` int UNSIGNED NOT NULL,
  `nombre` varchar(30) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `apellido` varchar(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  PRIMARY KEY (`id_priv`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE `administradores_nombres`
  ADD CONSTRAINT `fk_adm_nombres_admin` FOREIGN KEY (`id_priv`) REFERENCES `administradores` (`id_priv`) ON DELETE CASCADE;

ALTER TABLE `contrasenas`
  ADD CONSTRAINT `fk_contrasenas_admin` FOREIGN KEY (`id_priv_admin`) REFERENCES `administradores` (`id_priv`) ON DELETE CASCADE,
  ADD CONSTRAINT `fk_contrasenas_usuario` FOREIGN KEY (`id_priv_usuario`) REFERENCES `usuarios` (`id_priv`) ON DELETE CASCADE;

ALTER TABLE `correos`
  ADD CONSTRAINT `fk_correos_admin` FOREIGN KEY (`id_priv_admin`) REFERENCES `administradores` (`id_priv`) ON DELETE CASCADE,
  ADD CONSTRAINT `fk_correos_usuario` FOREIGN KEY (`id_priv_usuario`) REFERENCES `usuarios` (`id_priv`) ON DELETE CASCADE;

ALTER TABLE `dispositivos_info`
  ADD CONSTRAINT `fk_disp_info_identidad` FOREIGN KEY (`id_priv`) REFERENCES `dispositivos` (`id_priv`) ON DELETE CASCADE;

ALTER TABLE `dispositivos_registrados`
  ADD CONSTRAINT `fk_registro_admin` FOREIGN KEY (`id_priv_admin`) REFERENCES `administradores` (`id_priv`) ON DELETE CASCADE,
  ADD CONSTRAINT `fk_registro_dispositivo` FOREIGN KEY (`id_priv_dispositivo`) REFERENCES `dispositivos` (`id_priv`) ON DELETE CASCADE;

ALTER TABLE `dispositivos_seguridad`
  ADD CONSTRAINT `fk_disp_seguridad_identidad` FOREIGN KEY (`id_priv`) REFERENCES `dispositivos` (`id_priv`) ON DELETE CASCADE;

ALTER TABLE `usuarios_nombres`
  ADD CONSTRAINT `fk_usu_nombres_usuarios` FOREIGN KEY (`id_priv`) REFERENCES `usuarios` (`id_priv`) ON DELETE CASCADE;
