ALTER TABLE public.wfd_accounts ADD COLUMN role text NOT NULL DEFAULT 'firefighter' CHECK (role IN ('firefighter','officer','maintenance','admin'));
CREATE UNIQUE INDEX wfd_single_bootstrap_admin ON public.wfd_accounts ((1)) WHERE role='admin';
CREATE TABLE public.wfd_account_admin_audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 actor text NOT NULL,
 target_unit text NOT NULL CHECK (target_unit ~ '^[0-9]{3}$'),
 action text NOT NULL CHECK (action IN ('bootstrap','issue','disable','role')),
 detail text,
 occurred_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON public.wfd_account_admin_audit FROM PUBLIC;
