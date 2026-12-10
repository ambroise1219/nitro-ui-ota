\set ON_ERROR_STOP on

\getenv app_user POSTGRES_APP_USER
\getenv app_password POSTGRES_APP_PASSWORD
\getenv migrator_user POSTGRES_MIGRATOR_USER
\getenv migrator_password POSTGRES_MIGRATOR_PASSWORD
\getenv token_admin_user POSTGRES_TOKEN_ADMIN_USER
\getenv token_admin_password POSTGRES_TOKEN_ADMIN_PASSWORD
\getenv database_name POSTGRES_DB

SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'app_user',
  :'app_password'
) \gexec
SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'migrator_user',
  :'migrator_password'
) \gexec
SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'token_admin_user',
  :'token_admin_password'
) \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I, %I, %I', :'database_name', :'app_user', :'migrator_user', :'token_admin_user') \gexec

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SELECT format('CREATE SCHEMA ota AUTHORIZATION %I', :'migrator_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA ota TO %I', :'app_user') \gexec

SELECT format('ALTER ROLE %I SET search_path TO ota, public', :'app_user') \gexec
SELECT format('ALTER ROLE %I SET search_path TO ota, public', :'migrator_user') \gexec

SELECT format(
  'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA ota GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I',
  :'migrator_user',
  :'app_user'
) \gexec
SELECT format(
  'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA ota GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO %I',
  :'migrator_user',
  :'app_user'
) \gexec
SELECT format(
  'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA ota GRANT EXECUTE ON FUNCTIONS TO %I',
  :'migrator_user',
  :'app_user'
) \gexec
SELECT format(
  'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA ota GRANT USAGE ON TYPES TO %I',
  :'migrator_user',
  :'app_user'
) \gexec
