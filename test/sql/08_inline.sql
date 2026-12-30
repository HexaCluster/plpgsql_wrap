-- 08_inline.sql
--
-- DO blocks: the inline handler was not registered with the language.
SET client_min_messages = warning;
CREATE EXTENSION IF NOT EXISTS plpgsql_wrap;
RESET client_min_messages;

-- plain body
DO LANGUAGE plpgsql_wrap $$
DECLARE
    n int;
BEGIN
    SELECT count(*) INTO n FROM generate_series(1, 3);
    RAISE NOTICE 'plain body, n = %', n;
END
$$;

-- transaction control, as with plpgsql
CREATE TABLE il_tab (a int);
DO LANGUAGE plpgsql_wrap $$
BEGIN
    INSERT INTO il_tab VALUES (1);
    COMMIT;
    INSERT INTO il_tab VALUES (2);
    ROLLBACK;
END
$$;
SELECT * FROM il_tab;

-- wrapped body
CREATE FUNCTION il_void() RETURNS void LANGUAGE plpgsql_wrap AS $$
BEGIN
    INSERT INTO il_tab VALUES (3);
    COMMIT;
    RAISE NOTICE 'wrapped body';
END
$$;
SELECT prosrc AS blob FROM pg_proc WHERE proname = 'il_void' \gset
DO LANGUAGE plpgsql_wrap :'blob';
SELECT * FROM il_tab ORDER BY a;

-- compilation errors: the source is shown for a plain body only
DO LANGUAGE plpgsql_wrap $$ BEGIN RETURN 42; END $$;
CREATE FUNCTION il_int() RETURNS int LANGUAGE plpgsql_wrap AS $$ BEGIN RETURN 42; END $$;
SELECT prosrc AS blob FROM pg_proc WHERE proname = 'il_int' \gset
DO LANGUAGE plpgsql_wrap :'blob';

-- runtime error, then the session is still usable
DO LANGUAGE plpgsql_wrap $$ BEGIN RAISE EXCEPTION 'boom'; END $$;
DO LANGUAGE plpgsql_wrap $$ BEGIN RAISE NOTICE 'still usable'; END $$;

-- the language is untrusted: superusers only
CREATE ROLE regress_pwrap_il;
SET ROLE regress_pwrap_il;
DO LANGUAGE plpgsql_wrap $$ BEGIN RAISE NOTICE 'not reached'; END $$;
RESET ROLE;
DROP ROLE regress_pwrap_il;

DROP FUNCTION il_void(), il_int();
DROP TABLE il_tab;
