SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';
SET LOCAL search_path = pg_catalog, public, pg_temp;

LOCK TABLE public.role_permission, public.help_admin_default_grant IN SHARE ROW EXCLUSIVE MODE;

DELETE FROM public.role_permission rp
USING public.help_admin_default_grant g
WHERE (rp.role_id, rp.permission_id, rp.resource_id) = (g.role_id, g.permission_id, g.resource_id);

DROP TABLE public.help_admin_default_grant;
