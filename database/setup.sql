CREATE DATABASE IF NOT EXISTS cyber_threats_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES, DROP
  ON cyber_threats_db.*
  TO 'cyber_threats_app'@'localhost';

FLUSH PRIVILEGES;