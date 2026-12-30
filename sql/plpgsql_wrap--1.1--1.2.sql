-- plpgsql_wrap--1.1--1.2.sql
--
-- Register the inline handler: DO LANGUAGE plpgsql_wrap failed with
-- "language "plpgsql_wrap" does not support inline code execution".

\echo Use "ALTER EXTENSION plpgsql_wrap UPDATE TO '1.2'" to load this file. \quit

CREATE FUNCTION plpgsql_wrap.inline_handler(internal)
    RETURNS void
    LANGUAGE C STRICT
    AS '$libdir/plpgsql_wrap', 'pgwrap_inline_handler';

CREATE OR REPLACE LANGUAGE plpgsql_wrap
    HANDLER   plpgsql_wrap.call_handler
    INLINE    plpgsql_wrap.inline_handler
    VALIDATOR plpgsql_wrap.validator;
