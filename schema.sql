CREATE DATABASE IF NOT EXISTS login_system CHARACTER SET utf8mb4;
USE login_system;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(30) NOT NULL UNIQUE,
  email VARCHAR(100) NOT NULL UNIQUE,
  password_hash VARCHAR(100) NOT NULL,          
  role ENUM('user','admin') NOT NULL DEFAULT 'user',  -
  failed_attempts TINYINT NOT NULL DEFAULT 0,
  locked_until DATETIME NULL,
  consent_at DATETIME NOT NULL,                 
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_logs (       
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NULL,
  username_tried VARCHAR(50),
  event VARCHAR(40) NOT NULL,
  ip VARCHAR(45),
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


CREATE USER IF NOT EXISTS 'login_app'@'localhost' IDENTIFIED BY 'ChangeThisPassword!';
GRANT SELECT, INSERT, UPDATE ON login_system.users TO 'login_app'@'localhost';
GRANT SELECT, INSERT ON login_system.audit_logs TO 'login_app'@'localhost';
FLUSH PRIVILEGES;