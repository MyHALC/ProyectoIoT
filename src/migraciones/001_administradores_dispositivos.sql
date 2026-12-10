-- Migración 001: asignación de dispositivos a administradores.
-- Para una base iot2 que ya existe. Solo CREA una tabla nueva; no cambia ni borra datos.
-- Uso (desde la carpeta ProyectoIoT-Experimental):
--   mysql -u root -p -e "source migraciones/001_administradores_dispositivos.sql"

USE `iot2`;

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
