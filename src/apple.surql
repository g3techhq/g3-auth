DEFINE TABLE IF NOT EXISTS apple_challenge TYPE NORMAL SCHEMAFULL PERMISSIONS NONE;
DEFINE FIELD IF NOT EXISTS state ON apple_challenge TYPE string;
DEFINE FIELD IF NOT EXISTS nonce ON apple_challenge TYPE string;
DEFINE FIELD IF NOT EXISTS native ON apple_challenge TYPE bool;
DEFINE FIELD IF NOT EXISTS redirect_uri ON apple_challenge TYPE option<string>;
DEFINE FIELD IF NOT EXISTS return_to ON apple_challenge TYPE option<string>;
DEFINE FIELD IF NOT EXISTS expires_at ON apple_challenge TYPE datetime;
DEFINE INDEX IF NOT EXISTS apple_challenge_state_idx ON apple_challenge FIELDS state UNIQUE;
-- Set for an attempt an app runs through Apple's web page (Android): the
-- secret the app redeems the returned code with.
DEFINE FIELD IF NOT EXISTS handoff_secret ON apple_challenge TYPE option<string>;
-- A desktop app's handoff: its loopback listener, which the server's page
-- redirects to instead of the App Link.
DEFINE FIELD IF NOT EXISTS return_url ON apple_challenge TYPE option<string>;
-- A finished Android sign-in waiting for the app: a one-time code, which the
-- return link carries, and the secret only the app holds. Five minutes.
DEFINE TABLE IF NOT EXISTS apple_handoff TYPE NORMAL SCHEMAFULL PERMISSIONS NONE;
DEFINE FIELD IF NOT EXISTS code ON apple_handoff TYPE string;
DEFINE FIELD IF NOT EXISTS secret ON apple_handoff TYPE string;
DEFINE FIELD IF NOT EXISTS user ON apple_handoff TYPE string;
DEFINE FIELD IF NOT EXISTS is_new ON apple_handoff TYPE bool;
DEFINE FIELD IF NOT EXISTS destination ON apple_handoff TYPE string;
DEFINE FIELD IF NOT EXISTS expires_at ON apple_handoff TYPE datetime;
DEFINE INDEX IF NOT EXISTS apple_handoff_code_idx ON apple_handoff FIELDS code UNIQUE;
