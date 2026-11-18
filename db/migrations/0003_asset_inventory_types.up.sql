ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_type_check;
ALTER TABLE assets ADD CONSTRAINT assets_type_check CHECK (type IN (
    'root_domain','ip','subdomain','app','service','endpoint',
    'tenant','repo','runner','mobile_app','vendor_org'
));
