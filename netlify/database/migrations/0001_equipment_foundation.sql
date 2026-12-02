-- Additive pilot schema. No existing data is changed.
CREATE TABLE public.wfd_equipment (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 asset_number text,
 equipment_type text NOT NULL CHECK (length(btrim(equipment_type)) BETWEEN 1 AND 120),
 manufacturer text NOT NULL CHECK (length(btrim(manufacturer)) BETWEEN 1 AND 120),
 serial_number text,
 model text,
 manufacture_date_label text,
 firefighter_name_label text,
 assigned_unit text CHECK (assigned_unit IS NULL OR assigned_unit ~ '^[0-9]{3}$'),
 assigned_name_snapshot text,
 station text,
 apparatus text,
 size_label text,
 length_label text,
 nfpa_label text,
 style_number text,
 associated_asset_id uuid REFERENCES public.wfd_equipment(id),
 gear_status text NOT NULL DEFAULT 'Unconfirmed',
 notes text,
 created_by_unit text NOT NULL CHECK (created_by_unit ~ '^[0-9]{3}$'),
 created_by_name_snapshot text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(),
 revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
 archived_at timestamptz
);
CREATE UNIQUE INDEX wfd_equipment_asset_unique ON public.wfd_equipment (upper(btrim(asset_number))) WHERE nullif(btrim(asset_number),'') IS NOT NULL;
CREATE UNIQUE INDEX wfd_equipment_serial_unique ON public.wfd_equipment (upper(btrim(manufacturer)), upper(btrim(equipment_type)), upper(btrim(serial_number))) WHERE nullif(btrim(serial_number),'') IS NOT NULL;
CREATE INDEX wfd_equipment_assignment_idx ON public.wfd_equipment (assigned_unit);
CREATE TABLE public.wfd_equipment_audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 equipment_id uuid NOT NULL REFERENCES public.wfd_equipment(id) ON DELETE RESTRICT,
 action text NOT NULL CHECK (action IN ('create','update','archive','restore','import')),
 actor_unit text NOT NULL CHECK (actor_unit ~ '^[0-9]{3}$'),
 actor_name_snapshot text NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT now(),
 before_record jsonb,
 after_record jsonb
);
CREATE INDEX wfd_equipment_audit_asset_idx ON public.wfd_equipment_audit (equipment_id, occurred_at DESC);
REVOKE ALL ON public.wfd_equipment, public.wfd_equipment_audit FROM PUBLIC;
