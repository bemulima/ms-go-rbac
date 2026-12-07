SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog,public,pg_temp;
LOCK TABLE public.permission,public.role_permission,public.service_permission,public.principal_override,public.help_permission IN SHARE ROW EXCLUSIVE MODE;
-- CAP-77: define the editorial capability permission only, no role or principal grants.
ALTER TABLE public.help_permission DROP CONSTRAINT help_permission_action_check;
ALTER TABLE public.help_permission ADD CONSTRAINT help_permission_action_check CHECK(action IN ('help.catalog.read','help.topic.read','help.article.read','help.search.read','help.category.manage','help.topic.manage','help.article.manage','help.translation.manage','help.alias.manage','help.condition.manage','help.catalog.preview','help.catalog.validate','help.catalog.publish','help.catalog.rollback','help.audit.read','help.analytics.read','mcp.help.read','mcp.help.search','help.capability.manage'));
DO $$
DECLARE owned uuid;
BEGIN
    IF EXISTS(SELECT 1 FROM public.permission WHERE action='help.capability.manage' AND resource_kind='') THEN
        RAISE EXCEPTION 'refusing adoption of existing capability permission';
    END IF;
    INSERT INTO public.permission(action,resource_kind) VALUES('help.capability.manage','') RETURNING id INTO owned;
    INSERT INTO public.help_permission(action,permission_id) VALUES('help.capability.manage',owned);
END $$;
