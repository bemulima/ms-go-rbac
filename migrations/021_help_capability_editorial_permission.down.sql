SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog,public,pg_temp;
LOCK TABLE public.permission,public.role_permission,public.service_permission,public.principal_override,public.help_permission IN SHARE ROW EXCLUSIVE MODE;
DO $$
DECLARE owned uuid;
BEGIN
    SELECT h.permission_id INTO STRICT owned FROM public.help_permission h JOIN public.permission p ON p.id=h.permission_id AND p.action=h.action AND p.resource_kind='' WHERE h.action='help.capability.manage';
    IF EXISTS(SELECT 1 FROM public.role_permission WHERE permission_id=owned)
    OR EXISTS(SELECT 1 FROM public.service_permission WHERE permission_id=owned)
    OR EXISTS(SELECT 1 FROM public.principal_override WHERE permission_id=owned) THEN
        RAISE EXCEPTION 'capability permission has explicit assignments';
    END IF;
    DELETE FROM public.help_permission WHERE permission_id=owned;
    DELETE FROM public.permission WHERE id=owned;
END $$;
ALTER TABLE public.help_permission DROP CONSTRAINT help_permission_action_check;
ALTER TABLE public.help_permission ADD CONSTRAINT help_permission_action_check CHECK(action IN ('help.catalog.read','help.topic.read','help.article.read','help.search.read','help.category.manage','help.topic.manage','help.article.manage','help.translation.manage','help.alias.manage','help.condition.manage','help.catalog.preview','help.catalog.validate','help.catalog.publish','help.catalog.rollback','help.audit.read','help.analytics.read','mcp.help.read','mcp.help.search'));
