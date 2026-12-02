CREATE TABLE public.wfd_accounts (
 unit text PRIMARY KEY CHECK (unit ~ '^[0-9]{3}$'),
 password_hash text NOT NULL,
 temporary boolean NOT NULL DEFAULT true,
 enabled boolean NOT NULL DEFAULT true,
 failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 3),
 locked_until timestamptz,
 revision bigint NOT NULL DEFAULT 1,
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.wfd_account_sessions (
 token_hash text PRIMARY KEY,
 unit text NOT NULL REFERENCES public.wfd_accounts(unit) ON DELETE CASCADE,
 account_revision bigint NOT NULL,
 expires_at timestamptz NOT NULL
);
CREATE INDEX wfd_account_sessions_unit ON public.wfd_account_sessions(unit);
REVOKE ALL ON public.wfd_accounts, public.wfd_account_sessions FROM PUBLIC;
