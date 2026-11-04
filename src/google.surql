-- The single-use nonce each web Google sign-in carries in its ID token, so a
-- token cannot be replayed. Short-lived; the button asks for a fresh one
-- before it expires.
DEFINE TABLE IF NOT EXISTS google_nonce TYPE NORMAL SCHEMAFULL PERMISSIONS NONE;
DEFINE FIELD IF NOT EXISTS nonce ON google_nonce TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON google_nonce TYPE datetime;
DEFINE INDEX IF NOT EXISTS google_nonce_idx ON google_nonce FIELDS nonce UNIQUE;
