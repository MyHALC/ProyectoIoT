-- Consultas para mostrar la raíz de confianza en MariaDB.
-- Ejecutar:  docker exec -it iot_mariadb mariadb -uiot_app -piot_clave_local_2026 iot2

-- 1) Raíz: un solo administrador con es_master = 1 (la base impide un segundo).
SELECT id_pub, usuario, es_master FROM administradores;

-- 2) Cuentas con contraseña: hash Argon2id, llave de identidad cifrada (nunca en claro);
--    contra_cambiada = 0 significa "sigue con la provisional".
SELECT id_priv, COALESCE(id_priv_usuario, id_priv_admin) AS persona,
       LEFT(contrasena, 20) AS hash, contra_cambiada, LENGTH(llave_hmac_cifrada) AS bytes_llave_cifrada
FROM contrasenas;

-- 3) Administradores y usuarios.
SELECT 'administrador' AS tipo, a.id_pub, n.nombre, n.apellido FROM administradores a JOIN administradores_nombres n USING (id_priv)
UNION ALL
SELECT 'usuario', u.id_pub, n.nombre, n.apellido FROM usuarios u JOIN usuarios_nombres n USING (id_priv);

-- 4) Un segundo máster debe fallar (índice único uq_master_unico):
-- UPDATE administradores SET es_master = 1 WHERE es_master = 0 LIMIT 1;

-- 5) Sello: cambiar un dato sellado rompe la confianza de esa cuenta (401 al iniciar sesión):
-- UPDATE usuarios_nombres SET nombre = 'Otro' WHERE id_priv = <id_priv>;
