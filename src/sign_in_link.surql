-- Who was signed in when a Google or Apple sign-in started, so the callback,
-- which the session cookie does not reach on the web, can keep that account.
-- Single use and short-lived; `user` is the account record's key.
DEFINE TABLE IF NOT EXISTS sign_in_link TYPE NORMAL SCHEMAFULL PERMISSIONS NONE;
DEFINE FIELD IF NOT EXISTS token ON sign_in_link TYPE string;
DEFINE FIELD IF NOT EXISTS user ON sign_in_link TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON sign_in_link TYPE datetime;
DEFINE INDEX IF NOT EXISTS sign_in_link_token_idx ON sign_in_link FIELDS token UNIQUE;
DEFINE INDEX IF NOT EXISTS sign_in_link_user_idx ON sign_in_link FIELDS user;
