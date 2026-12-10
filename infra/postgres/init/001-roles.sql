\set ON_ERROR_STOP on

\getenv admin_user POSTGRES_ADMIN_USER
\getenv admin_password POSTGRES_ADMIN_PASSWORD
\getenv client_user POSTGRES_CLIENT_USER
\getenv client_password POSTGRES_CLIENT_PASSWORD
\getenv attestation_user POSTGRES_ATTESTATION_USER
\getenv attestation_password POSTGRES_ATTESTATION_PASSWORD
\getenv migrator_user POSTGRES_MIGRATOR_USER
\getenv migrator_password POSTGRES_MIGRATOR_PASSWORD
\getenv token_admin_user POSTGRES_TOKEN_ADMIN_USER
\getenv token_admin_password POSTGRES_TOKEN_ADMIN_PASSWORD
\getenv database_name POSTGRES_DB

SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'admin_user',
  :'admin_password'
) \gexec
SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'client_user',
  :'client_password'
) \gexec
SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'attestation_user',
  :'attestation_password'
) \gexec
SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'migrator_user',
  :'migrator_password'
) \gexec
SELECT format(
  'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
  :'token_admin_user',
  :'token_admin_password'
) \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I, %I, %I, %I, %I', :'database_name', :'admin_user', :'client_user', :'attestation_user', :'migrator_user', :'token_admin_user') \gexec

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SELECT format('CREATE SCHEMA ota AUTHORIZATION %I', :'migrator_user') \gexec

-- Object privileges are granted explicitly by the Control Plane migrations.
SELECT format('ALTER ROLE %I SET search_path TO ota, public', :'admin_user') \gexec
SELECT format('ALTER ROLE %I SET search_path TO ota, public', :'client_user') \gexec
SELECT format('ALTER ROLE %I SET search_path TO ota, public', :'attestation_user') \gexec
SELECT format('ALTER ROLE %I SET search_path TO ota, public', :'migrator_user') \gexec
SELECT format('ALTER ROLE %I SET search_path TO ota, public', :'token_admin_user') \gexec
