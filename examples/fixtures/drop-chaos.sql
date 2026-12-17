-- weekly cleanup, written at 03:00 by a tired intern
DROP TABLE audit_log;
DELETE FROM sessions;
UPDATE users SET flags = 0;
TRUNCATE events;
