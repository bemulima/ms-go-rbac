SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog,public,pg_temp;
LOCK TABLE public.permission,public.role_permission,public.service_permission,public.principal_override,public.help_permission IN SHARE ROW EXCLUSIVE MODE;
DO $$
DECLARE entry record;
BEGIN
    FOR entry IN SELECT h.action,h.permission_id FROM public.help_permission h JOIN public.permission p ON p.id=h.permission_id AND p.action=h.action AND p.resource_kind=''
    LOOP
        IF EXISTS(SELECT 1 FROM public.role_permission WHERE permission_id=entry.permission_id)
        OR EXISTS(SELECT 1 FROM public.service_permission WHERE permission_id=entry.permission_id)
        OR EXISTS(SELECT 1 FROM public.principal_override WHERE permission_id=entry.permission_id) THEN
            RAISE EXCEPTION 'Help permission has explicit assignments';
        END IF;
        DELETE FROM public.help_permission WHERE permission_id=entry.permission_id;
        DELETE FROM public.permission WHERE id=entry.permission_id;
    END LOOP;
    IF EXISTS(SELECT 1 FROM public.help_permission) THEN RAISE EXCEPTION 'Help permission metadata drift'; END IF;
END $$;
DROP TABLE public.help_permission;
