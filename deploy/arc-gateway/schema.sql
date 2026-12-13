CREATE TABLE IF NOT EXISTS arc_devices (
 device_id TEXT PRIMARY KEY NOT NULL,
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
 host TEXT NOT NULL,
 port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
 encrypted_token TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
 created_at INTEGER NOT NULL,
 updated_at INTEGER NOT NULL,
 UNIQUE(host,port),
 UNIQUE(user_id,device_id)
) STRICT;
CREATE TABLE IF NOT EXISTS arc_device_grants (
 user_id TEXT NOT NULL,
 device_id TEXT NOT NULL,
 resource_path TEXT NOT NULL CHECK(resource_path IN ('/arc/mcp','/arc-emulator/mcp')),
 is_default INTEGER NOT NULL DEFAULT 0 CHECK(is_default IN (0,1)),
 PRIMARY KEY(user_id,resource_path,device_id),
 FOREIGN KEY(user_id,device_id) REFERENCES arc_devices(user_id,device_id) ON DELETE CASCADE
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS arc_one_default_per_resource ON arc_device_grants(user_id,resource_path) WHERE is_default=1;
