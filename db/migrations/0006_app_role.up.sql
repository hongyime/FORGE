-- Add role column to assets for peripheral app classification.
ALTER TABLE assets ADD COLUMN IF NOT EXISTS role TEXT DEFAULT NULL;

-- Add check constraint for valid role values.
ALTER TABLE assets ADD CONSTRAINT chk_assets_role CHECK (
    type != 'app' OR role IS NULL OR role IN ('partner_portal', 'employee_app', 'supplier_system', 'mobile_backend', 'mobile_app')
);
