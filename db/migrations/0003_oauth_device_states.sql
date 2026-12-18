-- Device-code sign-ins reuse oauth_login_states; the device code is the
-- polling secret that stays server-side (the browser only ever holds `state`).
ALTER TABLE oauth_login_states ADD COLUMN IF NOT EXISTS device_code TEXT NOT NULL DEFAULT '';
