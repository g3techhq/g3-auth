-- Single-use links for verifying an email and resetting a password. Only a
-- SHA-256 of each token is kept, so a copy of the database cannot be used to
-- take over an account. Delete an account's rows with the account
-- (`DELETE account_token WHERE owner = $account`).
DEFINE TABLE IF NOT EXISTS account_token TYPE NORMAL SCHEMAFULL PERMISSIONS NONE;
DEFINE FIELD IF NOT EXISTS owner ON account_token TYPE record;
DEFINE FIELD IF NOT EXISTS token_hash ON account_token TYPE string;
DEFINE FIELD IF NOT EXISTS kind ON account_token TYPE 'verify' | 'reset';
DEFINE FIELD IF NOT EXISTS created_at ON account_token TYPE datetime DEFAULT time::now();
DEFINE FIELD IF NOT EXISTS expires_at ON account_token TYPE datetime;
DEFINE INDEX IF NOT EXISTS account_token_hash ON account_token FIELDS token_hash UNIQUE;
DEFINE INDEX IF NOT EXISTS account_token_owner ON account_token FIELDS owner;
