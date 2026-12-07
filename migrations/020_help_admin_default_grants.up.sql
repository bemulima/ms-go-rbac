SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';
SET LOCAL search_path = pg_catalog, public, pg_temp;

LOCK TABLE public.role, public.permission, public.help_permission IN SHARE MODE;
LOCK TABLE public.role_permission IN SHARE ROW EXCLUSIVE MODE;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.role WHERE key = 'admin') THEN
        RAISE EXCEPTION 'missing canonical admin role';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.help_permission) OR EXISTS (
        SELECT 1 FROM public.help_permission h
        JOIN public.permission p ON p.id = h.permission_id
        WHERE p.action <> h.action OR p.resource_kind <> ''
    ) THEN
        RAISE EXCEPTION 'Help permission metadata missing or inconsistent';
    END IF;
END $$;

CREATE TABLE public.help_admin_default_grant (
    role_id uuid NOT NULL,
    permission_id uuid NOT NULL,
    resource_id uuid NOT NULL CHECK (resource_id = '00000000-0000-0000-0000-000000000000'),
    PRIMARY KEY (role_id, permission_id, resource_id),
    FOREIGN KEY (role_id, permission_id, resource_id)
        REFERENCES public.role_permission (role_id, permission_id, resource_id) ON DELETE CASCADE
);

WITH inserted AS (
    INSERT INTO public.role_permission (role_id, permission_id, resource_id)
    SELECT r.id, h.permission_id, '00000000-0000-0000-0000-000000000000'::uuid
    FROM public.role r CROSS JOIN public.help_permission h
    WHERE r.key = 'admin'
    ON CONFLICT (role_id, permission_id, resource_id) DO NOTHING
    RETURNING role_id, permission_id, resource_id
)
INSERT INTO public.help_admin_default_grant (role_id, permission_id, resource_id)
SELECT role_id, permission_id, resource_id FROM inserted;
