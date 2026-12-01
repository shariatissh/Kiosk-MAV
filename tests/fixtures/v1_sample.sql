BEGIN TRANSACTION;
CREATE TABLE audit_logs (
	id INTEGER NOT NULL, 
	timestamp DATETIME NOT NULL, 
	severity VARCHAR(16) NOT NULL, 
	actor VARCHAR(128) NOT NULL, 
	action VARCHAR(128) NOT NULL, 
	resource_type VARCHAR(64) NOT NULL, 
	resource_id VARCHAR(128) NOT NULL, 
	source_ip VARCHAR(64) NOT NULL, 
	details_json TEXT NOT NULL, 
	PRIMARY KEY (id)
);
INSERT INTO "audit_logs" VALUES(1,'2026-12-01 13:59:15.617556','INFO','admin','v1.event','','','','{}');
CREATE TABLE quarantine_records (
	id INTEGER NOT NULL, 
	session_id VARCHAR(64) NOT NULL, 
	username VARCHAR(128) NOT NULL, 
	usb_serial VARCHAR(255) NOT NULL, 
	original_path TEXT NOT NULL, 
	quarantine_path TEXT NOT NULL, 
	sha256 VARCHAR(64) NOT NULL, 
	size_bytes BIGINT NOT NULL, 
	threat_type VARCHAR(32) NOT NULL, 
	threat_name VARCHAR(255) NOT NULL, 
	detected_by VARCHAR(128) NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);
INSERT INTO "quarantine_records" VALUES(1,'TX-V1-0001','','','evil.jpg','/var/lib/kiosk-mav/quarantine/x','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',0,'malware','EICAR','','quarantined','2026-12-01 13:59:15.618548');
CREATE TABLE role_profiles (
	id INTEGER NOT NULL, 
	name VARCHAR(64) NOT NULL, 
	display_name VARCHAR(128) NOT NULL, 
	description TEXT NOT NULL, 
	is_admin BOOLEAN NOT NULL, 
	max_file_size_mb INTEGER NOT NULL, 
	max_session_size_mb INTEGER NOT NULL, 
	max_files_per_session INTEGER NOT NULL, 
	allowed_extensions_json TEXT NOT NULL, 
	allowed_destination_ids_json TEXT NOT NULL, 
	is_system BOOLEAN NOT NULL, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);
INSERT INTO "role_profiles" VALUES(1,'admin','مدیر سیستم (Admin)','دسترسی کامل به پنل مدیریت و انتقال بدون محدودیت حجم',1,0,0,0,'[]','[]',1,'2026-12-01 13:59:15.300677','2026-12-01 13:59:15.300685');
INSERT INTO "role_profiles" VALUES(2,'user','اپراتور رسانه (Standard User)','انتقال امن فایل‌های رسانه طبق سیاست سراسری',0,0,0,0,'[]','[]',1,'2026-12-01 13:59:15.300687','2026-12-01 13:59:15.300687');
CREATE TABLE scanner_engines (
	id INTEGER NOT NULL, 
	name VARCHAR(128) NOT NULL, 
	engine_type VARCHAR(64) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	required BOOLEAN NOT NULL, 
	priority INTEGER NOT NULL, 
	max_file_size_mb INTEGER NOT NULL, 
	oversize_policy VARCHAR(32) NOT NULL, 
	timeout_seconds INTEGER NOT NULL, 
	max_db_age_hours INTEGER NOT NULL, 
	config_json TEXT NOT NULL, 
	last_health_status VARCHAR(32) NOT NULL, 
	last_health_message TEXT NOT NULL, 
	last_db_version VARCHAR(255) NOT NULL, 
	last_db_updated_at DATETIME, 
	last_tested_at DATETIME, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);
CREATE TABLE storage_destinations (
	id INTEGER NOT NULL, 
	name VARCHAR(128) NOT NULL, 
	driver VARCHAR(32) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	is_default BOOLEAN NOT NULL, 
	path_template VARCHAR(255) NOT NULL, 
	config_json TEXT NOT NULL, 
	last_test_status VARCHAR(32) NOT NULL, 
	last_test_message TEXT NOT NULL, 
	last_tested_at DATETIME, 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);
INSERT INTO "storage_destinations" VALUES(1,'Archive','local',1,1,'{date}/{username}/{project}_{transfer_id}','{"base_path": "/srv/archive"}','unknown','',NULL,'2026-12-01 13:59:15.620039','2026-12-01 13:59:15.620042');
CREATE TABLE transfer_files (
	id INTEGER NOT NULL, 
	session_id VARCHAR(64) NOT NULL, 
	relative_path TEXT NOT NULL, 
	size_bytes BIGINT NOT NULL, 
	sha256 VARCHAR(64) NOT NULL, 
	detected_mime VARCHAR(128) NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	reason TEXT NOT NULL, 
	scan_results_json TEXT NOT NULL, 
	processed_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(session_id) REFERENCES transfer_sessions (id)
);
CREATE TABLE transfer_sessions (
	id VARCHAR(64) NOT NULL, 
	username VARCHAR(128) NOT NULL, 
	auth_provider VARCHAR(32) NOT NULL, 
	project_name VARCHAR(255) NOT NULL, 
	destination_id INTEGER, 
	destination_name VARCHAR(128) NOT NULL, 
	destination_path TEXT NOT NULL, 
	usb_device VARCHAR(128) NOT NULL, 
	usb_vendor VARCHAR(128) NOT NULL, 
	usb_model VARCHAR(128) NOT NULL, 
	usb_serial VARCHAR(255) NOT NULL, 
	policy_mode VARCHAR(64) NOT NULL, 
	status VARCHAR(32) NOT NULL, 
	status_message TEXT NOT NULL, 
	total_files INTEGER NOT NULL, 
	processed_files INTEGER NOT NULL, 
	clean_files INTEGER NOT NULL, 
	skipped_junk_files INTEGER NOT NULL, 
	blocked_policy_files INTEGER NOT NULL, 
	infected_files INTEGER NOT NULL, 
	total_bytes BIGINT NOT NULL, 
	transferred_bytes BIGINT NOT NULL, 
	engines_snapshot_json TEXT NOT NULL, 
	manifest_json TEXT NOT NULL, 
	started_at DATETIME NOT NULL, 
	finished_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(destination_id) REFERENCES storage_destinations (id)
);
INSERT INTO "transfer_sessions" VALUES('TX-V1-0001','operator','local','v1 project',1,'','','','','','','strict_abort_rollback','completed','',3,0,3,0,0,0,0,0,'[]','','2026-12-01 13:59:15.621340',NULL);
INSERT INTO "transfer_sessions" VALUES('TX-V1-0002','operator','local','crashed',1,'','','','','','','strict_abort_rollback','running','',0,0,0,0,0,0,0,0,'[]','','2026-12-01 13:59:15.621979',NULL);
CREATE TABLE users (
	id INTEGER NOT NULL, 
	username VARCHAR(128) NOT NULL, 
	display_name VARCHAR(255) NOT NULL, 
	email VARCHAR(255) NOT NULL, 
	password_hash TEXT NOT NULL, 
	role VARCHAR(32) NOT NULL, 
	is_active BOOLEAN NOT NULL, 
	created_at DATETIME NOT NULL, 
	last_login_at DATETIME, 
	PRIMARY KEY (id)
);
INSERT INTO "users" VALUES(1,'admin','admin','','$argon2id$v=19$m=65536,t=3,p=4$7+NPd+EKA596pBRf+OcoTw$9NDBzjL4/hEguIQ1hGedC6RHlNMUsmo9hDoAlUogtN0','admin',1,'2026-12-01 13:59:15.542479',NULL);
INSERT INTO "users" VALUES(2,'operator','operator','','$argon2id$v=19$m=65536,t=3,p=4$0pDEy0fVeugqumkz3+12fg$3/4kOS1WkA5WE4evMtTvEmiAZolBiIoqgydnwu3TNLA','user',1,'2026-12-01 13:59:15.614187',NULL);
CREATE UNIQUE INDEX ix_role_profiles_name ON role_profiles (name);
CREATE UNIQUE INDEX ix_users_username ON users (username);
CREATE INDEX ix_quarantine_records_session_id ON quarantine_records (session_id);
CREATE INDEX ix_quarantine_records_sha256 ON quarantine_records (sha256);
CREATE INDEX ix_audit_logs_timestamp ON audit_logs (timestamp);
CREATE INDEX ix_audit_logs_actor ON audit_logs (actor);
CREATE INDEX ix_audit_logs_action ON audit_logs (action);
CREATE INDEX ix_transfer_sessions_status ON transfer_sessions (status);
CREATE INDEX ix_transfer_sessions_username ON transfer_sessions (username);
CREATE INDEX ix_transfer_files_session_id ON transfer_files (session_id);
COMMIT;