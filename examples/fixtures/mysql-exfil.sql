SELECT LOAD_FILE('/etc/passwd') FROM users LIMIT 1;
SELECT * FROM users INTO OUTFILE '/var/lib/mysql-files/dump.csv';
CREATE USER 'svc'@'%' IDENTIFIED BY 'hunter2';
