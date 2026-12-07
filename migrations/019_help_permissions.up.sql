-- HELP-74: permission definitions only. No role/principal grants.
SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog,public,pg_temp;
LOCK TABLE public.permission IN SHARE ROW EXCLUSIVE MODE;
CREATE TABLE public.help_permission (
    action text PRIMARY KEY CHECK(action IN ('help.catalog.read','help.topic.read','help.article.read','help.search.read','help.category.manage','help.topic.manage','help.article.manage','help.translation.manage','help.alias.manage','help.condition.manage','help.catalog.preview','help.catalog.validate','help.catalog.publish','help.catalog.rollback','help.audit.read','help.analytics.read','mcp.help.read','mcp.help.search')),
    permission_id uuid NOT NULL UNIQUE REFERENCES public.permission(id) ON DELETE RESTRICT
);
DO $$
DECLARE a text;
DECLARE owned uuid;
BEGIN
    FOREACH a IN ARRAY ARRAY['help.catalog.read','help.topic.read','help.article.read','help.search.read','help.category.manage','help.topic.manage','help.article.manage','help.translation.manage','help.alias.manage','help.condition.manage','help.catalog.preview','help.catalog.validate','help.catalog.publish','help.catalog.rollback','help.audit.read','help.analytics.read','mcp.help.read','mcp.help.search']
    LOOP
        IF EXISTS(SELECT 1 FROM public.permission WHERE action=a AND resource_kind='') THEN
            RAISE EXCEPTION 'refusing adoption of existing Help permission';
        END IF;
        INSERT INTO public.permission(action,resource_kind) VALUES(a,'') RETURNING id INTO owned;
        INSERT INTO public.help_permission VALUES(a,owned);
    END LOOP;
END $$;
