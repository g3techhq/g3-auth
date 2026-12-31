# Changelog

All notable changes to `g3-auth` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.0] - 2026-12-31

**Before a server gets this version**, set `CLIENT_IP_HEADER` there if its limits
count by address (`RateLimits::client_ip_header_from_env`). See Changed.

### Security

- `email` needs lettre 0.11.26, which fixes eleven advisories, among them forged
  replies before STARTTLS (RUSTSEC-2026-0560 to 0565, 0665 to 0669).
- `KeyBy::ClientIp` counts an IPv6 address as its /64, and a /48 may send ten
  times as much. One household or server has a /64 to itself, so any limit by
  address could be passed by changing address.
- A request that one of its client's own limits refuses no longer counts against
  a `KeyBy::Global` limit, so one address cannot use up what everybody shares.
  That needs the address header: without it, made-up session cookies still can.
- `SessionLayer` takes the session cookie out of any answer marked `public`.

### Changed

- **Breaking:** `SessionLayer::with_cookie_name` is gone. The layer reads the
  names from the store's `SessionConfig`.
- **Breaking:** the `rate-limit` feature no longer turns `server` on. An app that
  has only `g3-auth/rate-limit` in its server feature adds `g3-auth/server`.
- **Breaking:** the web's `GoogleSignIn` is a button of ours that matches
  `AppleSignIn`, not the one Google's script draws. That one took its language
  from the visitor's IP address (a VPN could make it Russian), came in a few
  fixed looks at most 400 pixels wide, and vanished where a content blocker
  stops Google's script.
  - `GOOGLE_SCHEMA` has to be loaded: without a nonce from the server the web
    button cannot sign in.
  - `GoogleCallback`'s `credential` is an `Option`, beside the `state` and
    `error` Google posts.
  - `csrf::DoubleSubmit::GOOGLE` compares the `google_state` cookie with
    `state`.
- Both buttons show the provider's logo beside the label, not at the button's
  edge.
- `SessionLayer`: an ordinary answer under `/api/` no longer carries the session
  cookie. One that was long under way could bring back an account that had since
  signed out. Apps kept lists of their own routes against that, and a route
  missing from a list (`delete_account`, `apple_signin_handoff`) left the browser
  with a session that was gone. The layer knows which requests signed someone in
  or out, so an app can delete its list and filter.
- `SessionLayer` renews a signed-in session's cookie once a week on an API
  answer. An installed app loads no pages from the server, so with such a list it
  was signed out 100 days after its sign-in, and a guest lost their data.
- `SessionLayer` marks an answer under `/api/` that has no `Cache-Control` as
  `private, no-store`.
- The social buttons are not offered in a hosted desktop app. They opened the
  system's browser with an address the provider refuses, and nothing came back.
- Without an address header, signed-out visitors of an installed app now share
  one bucket of a `KeyBy::ClientIp` limit, since ordinary API answers give no
  session cookie. A release build says so when it starts.
- `Limit` paths may be routes: `/apps/{app}/buy` counts every app's page.

### Fixed

- Requests that arrived together for a session that was not in memory waited ten
  seconds and got a 503, all but the first: right after `delete_account`, for
  one. Each waited for the turn that it held itself.
- A sign-in whose client went away at the wrong moment is finished by the
  client's next request, on an API call too: its answer carries the new session.
- `GoogleSignIn` and `AppleSignIn` say so when the web sign-in cannot start.
  They only logged it to the console, so a press seemed to do nothing.
- An empty client id or Services ID, which an image built without one passes
  on, disables the button.
- A browser whose Google sign-in does not finish goes back to the app, where the
  button says why; it was left on a page with one line of text. That happened
  with two tabs, on a page from before an update, after Back and choosing again
  (who is signed in by then goes on to the app), and when another account has the
  email. No account is ever linked by its email. An app names its pages with
  `GoogleConfig::sign_in_path` and, where a guest can save their account,
  `guest_path`. An installed app gets a 409 when the email is taken.

## [0.9.0] - 2026-12-25

### Security

- Phone and desktop apps (`mobile`, `desktop`) check the server's TLS
  certificate. The session client accepted any certificate, in release builds
  too, so someone on the network path could read passwords and session
  cookies. Windows, macOS, iOS and Linux use the system's trusted roots;
  Android uses Mozilla's roots, built into the app, so a server whose
  certificate comes from a private authority no longer works there. A debug
  build still accepts any certificate from a development server on the same
  machine (`localhost`, `127.0.0.1`, `[::1]`, `*.localhost`, `*.test`, and
  the Android emulator's `10.0.2.2`).

- **A sign-out could be undone.** Use `g3_auth::SessionLayer` in place of
  `axum_session::SessionLayer`; an app that keeps the old one is not fixed.
  While one request signed out or switched accounts, another of the same
  browser that was still reading the session from the database, as after a
  restart, put its older copy back. The old session id stayed signed in.
- With the same layer, only a sign-in's own answer carries the new session. A
  request that used the old session id and ended while the sign-in was being
  answered could be given the signed-in session.

### Added

- `SessionLayer`, over the same `SessionStore`. Change the import in the app's
  router; nothing else moves. Requests wait for each other only while their own
  session is read from the database, or is moved by a sign-in or sign-out. After
  ten seconds they answer 503 with `Retry-After: 5`, and a sign-in or sign-out
  that waited that long leaves the session signed out.
- `RequestSession`, which `SessionContext::auth_session` now is. It derefs to
  `AuthSession`.

### Changed

- **Breaking:** the sign-in buttons are built on g3-ui 0.10. An app changes its
  g3-ui requirement at the same time, or it builds two copies of g3-ui.
- **Breaking:** `email::sign_in`, `email::verify_email` and
  `email::reset_password` take a `&RequestSession`. Passing the
  `auth_session` of a `SessionContext` compiles as before.
- The guide no longer tells apps to mark existing password accounts as
  confirmed when they adopt email confirmation. They get a link at their next
  sign-in instead.

### Fixed

- Each desktop app (`desktop`) keeps its session in a keyring entry of its own.
  All of them shared one, so signing in to one app could sign the user out of
  the others, and macOS asked for a password at every launch of the second app,
  before its window opened. The first launch takes the shared entry over, and
  macOS may ask for the password that once.
- A debug build on the iOS simulator stays signed in when the app is installed
  again. Each install has a new container folder, and the key of the session
  file was made from the whole path.
- With `g3_auth::SessionLayer`, a sign-in is no longer lost to another request
  of the same browser. One that ended during the sign-in could take its
  session, one that ended later brought the old session id back, and one that
  was still reading the session replaced it with its copy.
- A `DbPool` connection marked dead that starts answering again (the SDK
  reconnected after the database came back) is leased again. It was skipped
  until the app restarted, leaving the pool one connection short.

## [0.8.1] - 2026-12-21

### Added

- `DbPool::with_request_timeout(paths, limit)`: a route's own time limit in
  `lease_db`, or none. 0.8.0's 60 s limit cut off work that is honestly long,
  such as a file import, part way through.

## [0.8.0] - 2026-12-21

### Added

- `DbPool` health checks: every `SURREALDB_POOL_HEALTH_SECS` (default 10) each
  connection is checked, with a 5 s limit; one that fails twice in a row is
  replaced with a freshly opened connection, and leases skip it meanwhile.
- `lease_db` request time limit, `SURREALDB_REQUEST_TIMEOUT_SECS` (default 60):
  a request still running answers 503 with `Retry-After: 5`, and its
  connection is checked at once.

### Changed

- **Breaking:** `DbPoolConfig` has two new fields, `health_every` and
  `request_timeout`; struct literals must set them (or use
  `..DbPoolConfig::default()`).

### Fixed

- A database connection the server dropped no longer hangs every request on
  it forever. Under load on staging, SurrealDB 4.1 closed the app's
  WebSockets and media-mancer stopped answering until it was restarted.

## [0.7.0] - 2026-12-21

### Changed

- **Breaking:** built on SurrealDB 4.1.2 (was 4.0.1), pinned exactly like the
  apps. Apps move to `surrealdb = "=4.1.2"`, `surrealdb-types = "=4.1.2"` and
  `g3-auth = "0.7"` together; a SurrealDB 4.0.1 server keeps working with it,
  and a 4.1.2 server with 0.6.

## [0.6.0] - 2026-12-20

### Added

- `DbPool`: a pool of SurrealDB connections that opens another in the
  background when every open one is busy, up to a maximum, and closes extras
  once idle. Sized from `SURREALDB_POOL_MIN`, `SURREALDB_POOL_MAX`,
  `SURREALDB_POOL_GROW_AT` and `SURREALDB_POOL_IDLE_SECS` with
  `DbPoolConfig::from_env` (default: one connection, as before). The
  `lease_db` middleware leases the least busy connection for each request and
  provides it as `Extension(Arc<Surreal<C>>)`, so `SessionContext` is
  unchanged. `DbPool::with_first` adopts a connection the app already opened
  as the pool's first. On SurrealDB 4.1 one WebSocket connection caps an app at about
  12k queries a second; a few pooled connections lift that.

### Changed

- **Breaking:** `AuthSessionLayer` and `AuthSession` take a `DbPool<C>` where
  they took an `Arc<Surreal<C>>`, and `SurrealSessionPool::new` takes anything
  that converts into one, so user loading and session reads spread across the
  pool. Apps build a `DbPool`, pass `Some(pool.clone())` to
  `AuthSessionLayer::new` and `SurrealSessionPool::new(pool.clone())`, and
  replace `.layer(Extension(Arc::clone(&db)))` with
  `.layer(from_fn_with_state(pool.clone(), g3_auth::lease_db::<Client>))`.
  An `Arc<Surreal<C>>` converts into a fixed one-connection pool
  (`DbPool::from`).

## [0.5.1] - 2026-12-19

### Added

- Every query this crate runs (sessions, the signed-in user, sign-in hand-offs,
  email tokens) is named in the app's traces as a `db auth.<module>.<function>`
  span, the shape g3-telemetry's `.traced` gives an app's own queries, so
  SurrealDB's spans for them nest under a name instead of straight under the
  request. Nothing changes for an app that exports no traces.

## [0.5.0] - 2026-12-18

### Changed

- **Breaking:** the sign-in buttons use g3-ui 0.9. Apps change their
  requirements to `g3-auth = "0.5"` and `g3-ui = "0.9"` together, or they build
  two copies of g3-ui.

## [0.4.0] - 2026-12-17

### Changed

- **Breaking:** the Google and Apple buttons use g3-native-plugins 0.7, which
  has no `NativePlugins` context: they make the `Auth` handle themselves, so
  an app needs no provider for them. An app on g3-auth 0.4 must use
  g3-native-plugins 0.7 too, or it builds two copies of the plugins.
- **Breaking:** the buttons use g3-ui 0.8, which is on g3-route-transitions
  0.7; an app on g3-auth 0.4 uses g3-ui 0.8.

## [0.3.0] - 2026-12-14

### Fixed

- `google` and `apple` build with upstream Dioxus: they turned on
  `dioxus/timers`, which only the Gateway3B fork has, and now depend on
  `dioxus-timers` directly.

### Added

- **Sign-in in a hosted app.** In a hosted page (the Dioxus fork's hosted
  mode: the web build in the app's WebView, beside its native host),
  `GoogleSignIn` and `AppleSignIn` run the phone's own flows through the host
  instead of the web ones, which Google refuses in a WebView. The phone is
  the host's (`dioxus::hosted::platform()`), and the requests to the server
  are made by the host, so the session lands in its cookie jar, which the page
  then uses. Native builds behave as before. Turn on the new `hosted` feature
  in the app's `hosted-page` and `hosted-host` features; it needs the fork.

- **Sign in with Google on iOS.** `GoogleSignIn` opens Google's sign-in in the
  system's authentication browser (`ASWebAuthenticationSession`, through
  g3-native-plugins) with the app's **iOS** OAuth client, and posts the ID
  token to the same callback, with the same nonce, as Android. Set
  `GOOGLE_IOS_CLIENT_ID` at build time (or the new `ios_client_id` prop) and on
  the server (or `GoogleConfig::ios_client_id`), which now accepts tokens
  issued to the iOS client beside the web one. Without it the iOS button stays
  disabled, as before.
- **Sign in with Apple on Android.** `AppleSignIn` opens Apple's web sign-in in
  a Custom Tab and collects the session through a one-time code the server's
  page hands back with the App Link `<APP_ORIGIN>/open?g3_apple_handoff=…`,
  redeemed with a secret only the app holds. New public paths
  `APPLE_START_PATH` and `APPLE_HANDOFF_PATH`, `ApplePrepare::handoff`,
  `AppleChallenge::handoff`, `AppleConfig::return_url`, and
  `apple::handoff_code`. **Reload `APPLE_SCHEMA`**: it adds
  `apple_challenge.handoff_secret` and the `apple_handoff` table.
- Needs g3-native-plugins with `start_apple_auth_in_browser` and iOS
  `start_google_auth` (its `[Unreleased]`).

### Changed

- The phone sign-in flows await g3-native-plugins' `Auth::sign_in_with_…`
  requests instead of polling the plugin every quarter second; the time
  limits (two minutes, ten for Apple's browser flow and Google on iOS) are
  unchanged.

- `ApplePrepare` and `AppleChallenge` have a new field each (`handoff`), so
  code building them with a struct literal must add it (`handoff: false`,
  `handoff: None`). Their JSON is unchanged for existing clients.

### Changed

- Resend account email now uses the official `resend-rs` SDK over HTTPS.
  Configure `RESEND_API_KEY`, `RESEND_FROM` and optional `RESEND_REPLY_TO`.
  Existing `SMTP_HOST=smtp.resend.com` deployments use the SDK with their
  `SMTP_PASSWORD`, `SMTP_FROM` and `SMTP_REPLY_TO` settings unchanged.
  Other providers and explicit `Mailer::smtp` calls still use SMTP.

- **A release build with a Services ID needs `APP_ORIGIN`** (or
  `AppleConfig::origin`): `apple_router` panics at startup, naming the
  variable, when it is missing or not an `http(s)` URL. It used to fall back
  to `http://localhost:8080`, sending every web Sign in with Apple to
  localhost. Debug builds keep the fallback; the native flow needs no origin.
- **Requires Dioxus `=0.8.0-alpha.4`** (was 0.7.9), and g3-native-plugins 0.5
  with `google` or `apple`.
- `mobile` and `desktop` keep the session cookie with g3-auth's own jar,
  adapted from dioxus-cookie (whose crates.io 0.2 requires Dioxus 0.7), so
  apps no longer patch in a dioxus-cookie fork. It reads and writes the same
  keyring entry and vault file, so a signed-in app stays signed in.
- On Android and iOS, `google` and `apple` turn on reqwest 0.13's `form` and
  `query` features: the fork's server-function client is reqwest 0.13, where
  they are opt-in, and the native buttons post through it.

### Added

- **Email verification and password reset** (`email` feature): a
  `Mailer` configured from `RESEND_*` (or `SMTP_*` for other providers; a
  debug build without delivery configuration logs messages instead),
  verification, reset and "password changed" messages, single-use links in
  `account_token` (`ACCOUNT_TOKEN_SCHEMA`, hashed, 24 hours and 30 minutes),
  `sign_in` that refuses an unconfirmed email and mails a fresh link,
  `request_password_reset`, `verify_email`, `reset_password`, and
  `enforce_credential_epoch`, which signs other devices out after a reset.
  Accounts need `email_verified` and `session_epoch` fields; see the
  `email` module docs. `Mailer::unavailable` lets a server start without
  SMTP and still sign confirmed accounts in, and
  `release_unconfirmed_email` lets a Google or Apple sign-in take back an
  address someone else claimed and never confirmed.
- `credentials::{CHECK_YOUR_EMAIL, EMAIL_NOT_VERIFIED, RESET_EMAIL_SENT,
  INVALID_LINK}`: the messages those flows show.

- On Android, the Google button asks `GOOGLE_PREPARE_PATH` for a nonce and
  passes it to Credential Manager (g3-native-plugins'
  `start_google_auth_with_nonce`), so native ID tokens are single use too. If
  the prepare request fails or the server issues no nonce, it signs in without
  one, as before.
- `g3_auth::forget_native_session()` (and `forget_native_cookies` for renamed
  cookies) removes the session cookie `init` persisted in the Keychain,
  Keystore or OS keyring, for an app to call after deleting the account. It
  does nothing on the web and the server. The crate docs list g3-auth's part
  of an account deletion.
- Google ID tokens from the web button carry a single-use nonce.
  `GOOGLE_PREPARE_PATH` now answers `200` with a `GooglePrepared { nonce }`
  (it answered `204`), the button passes the nonce to Google (asking for a
  fresh one every 45 minutes while it is on the page), and the callback
  consumes it, so a captured token cannot be replayed. A token whose nonce was
  not issued or was already used is refused. **Load the new `GOOGLE_SCHEMA`**
  (the `google_nonce` table); without it, in a database that refuses undefined
  tables, the button signs in without a nonce as before. Tokens with no nonce
  (Android, older pages) are still accepted unless
  `GoogleConfig::require_nonce(true)`.
- `record-id` feature: `g3_auth::RecordId`, `RecordIdKey` and `Table`.
  SurrealDB's types on the server; on web and mobile, copies with the same
  JSON and CBOR encoding that only model string, number and UUID keys, so the
  client build no longer includes SurrealDB's `Value` (regex, geometry).
- Opt-in account tracking, legacy session indexing and permanent account-session
  retirement with a transactional fence against delayed session writes. Apply
  the updated session schema before enabling tracking; encrypted/unknown legacy
  formats fail rather than claiming complete cleanup.
- Social sign-in can keep a guest's account. `GoogleAccounts` and
  `AppleAccounts` gain `find_link_or_create`, which also receives a
  `SignInContext` naming whoever was signed in when the sign-in started; it
  defaults to `find_or_create`, so existing implementations are unchanged.
  The web callbacks are cross-site posts the session cookie does not reach, so
  the routers record that account in a single-use `sign_in_link` before the
  visitor leaves: Apple's prepare keys it by `state`, and the Google button now
  posts to the new public `GOOGLE_PREPARE_PATH`, which sets an `HttpOnly`
  cookie only the callback receives. **Load `SIGN_IN_LINK_SCHEMA`** (or copy
  it into the app's schema) before deploying: a signed-in visitor's Apple or
  Google sign-in fails without the table.

### Fixed

- The Google and Apple callbacks renew the session id explicitly when they
  sign someone in, so a native client's existing session (a guest's, or one
  planted before sign-in) never becomes the signed-in one. axum_session_auth
  0.20's `login_user` already renews it; a test now pins that the id changes
  and the old one signs nobody in.
- The Google callback keeps one ID-token verifier per client id (renewed
  hourly) instead of building one per request, so Google's certificates are
  cached rather than fetched for every sign-in.
- Apple's signing keys are cached for up to an hour instead of fetched on every
  sign-in; a token naming a key the cache lacks fetches them again (at most
  once a minute), so Apple's rotation is still picked up. The Apple HTTP client
  is shared too.
- `apple_router` warns at startup when Sign in with Apple is configured
  without a complete, readable signing key (`APPLE_TEAM_ID`, `APPLE_KEY_ID`,
  `APPLE_PRIVATE_KEY` or `APPLE_PRIVATE_KEY_PATH`). Without it the code is
  never exchanged, so accounts get no refresh token and `revoke_token` cannot
  unlink them on deletion. The warning names variables, never values.
- The `apple` feature builds for iOS again. On the Dioxus fork the button's
  click handler must be callable more than once, and the iOS branch moved
  `return_to` into the sign-in task on the first click.
- Sign in with Apple on iOS no longer reports "cancelled" the moment the
  sheet opens. g3-native-plugins 0.4 marks the attempt as awaiting only once
  the main queue opens the sheet, so the button's first check, made straight
  after starting it, read "idle"; the button now waits before its first check.
- `GoogleSignIn` on iOS is the disabled button, as documented for a
  platform with no flow. It drew Google's web button inside the app's
  WebView, whose origin Google cannot register and where it refuses to sign
  anyone in. Leave the button out of iOS screens.
- The Google callback no longer answers a failed sign-in with the reason
  (a database error, or the app's own `GoogleAccounts` error). It logs it,
  as the Apple callback does, and answers with a fixed message.
- The sign-in CSRF check reads every `Cookie` header. An HTTP/2 client may
  send each cookie in a header of its own, and a state cookie outside the
  first one was taken as missing, which refused a genuine sign-in.

### Documentation

- Require disabling the upstream user cache when deleted or filtered accounts
  must lose authorization on other devices on their next request. Session-payload
  erasure, provider cleanup and privacy recovery remain separate app operations.

## [0.2.0] - 2026-10-18

### Changed

- The `apple` and `google` features depend on g3-ui 0.6 (was 0.5), so an app
  on g3-ui 0.6 builds one copy of it. The buttons use only `Button` and
  `Text`, which did not change.

### Fixed

- The web "Sign in with Google" button suits a dark app. It no longer sits
  on a white slab wider than the button, which a dark color-scheme gave
  Google's iframe, and it uses Google's dark (`filled_black`) theme when the
  page is dark.

## [0.1.3] - 2026-10-11

- Reject staged local shared-library dependencies in the commit hook.

- Add `KeyBy::Global` to bound expensive endpoint work when clients rotate cookies. Prepare version 0.1.3 for the unreleased authentication and security changes.

### Added

- `credentials`: the email and password rules and their messages
  (`normalize_email`, `validate_email`, `validate_password`, `validate_signup`,
  `existing_account_message`), with no feature and no I/O, so a form and a server
  function check the same thing. Three apps each had a copy.
- The `apple` feature: `apple::AppleSignIn`, a "Sign in with Apple" button for
  the web and iOS, and with `server` the `apple::apple_router` that issues each
  attempt a single-use `state` and `nonce`, verifies Apple's identity token
  (signature, issuer, audience, expiry, nonce), exchanges the authorization
  code when a signing key is configured, and starts the session. The app
  supplies only `AppleAccounts`. `apple::revoke_token` revokes the grant when an
  account is deleted, which App Store review requires. Load `APPLE_SCHEMA` for
  the `apple_challenge` table. `AppleSignIn { return_to }` and
  `AppleAccounts::destination` carry "where the visitor was headed" through the
  attempt; the app validates it.
- `csrf`: `DoubleSubmit` and `protect`, a login-CSRF check for a callback that a
  provider posts from its own page.

- `GoogleSignIn { return_to }` and `GoogleAccounts::destination`, the same as for
  Apple: where the visitor was headed travels in the callback's query string and
  the app validates it.

- The `rate-limit` feature: `rate_limit::RateLimits`, limits on the endpoints
  where volume is the abuse (sign-in, sign-up, codes), keyed on the session or on
  an address header the app names, answered with a 429 the client reads as a
  server function error.

### Fixed

- **Security:** the Google callback did not compare `g_csrf_token`, the cookie
  and form field Google sends so a receiver can tell its own post from a
  forged one. A page could sign a visitor in as the attacker's Google account
  by posting a token of its own. A browser post (one with an `Origin` header)
  now needs the cookie and field to match; the Android flow, which has no
  `Origin`, is unchanged.

## [0.1.2] - 2026-10-08

### Added

- `g3_auth::init()` and the `mobile` / `desktop` features: a phone or desktop
  app's HTTP client keeps cookies in memory, so the session was lost on every
  relaunch. `init()` (first thing in `main`, a no-op on web and server)
  persists it in the Keychain, the Keystore or the OS keyring through
  `dioxus-cookie`.
- The `google` feature: `google::GoogleSignIn`, a "Sign in with Google" button
  for web (Google's own) and Android (the system Credential Manager), and with
  `server` the `google::google_router` callback that verifies the ID token and
  starts the session. The app supplies only `GoogleAccounts`, which maps a
  Google identity to its own account row.

## [0.1.1] - 2026-09-26

### Changed

- The guard lets `/.well-known/` through without a session (via
  `is_static_asset`): its files (Android asset links, Apple's app site
  association, `security.txt`, ACME challenges) exist for clients that never
  have one, and usually come from a library rather than a function an app
  could mark `#[public]`.

## [0.1.0] - 2026-09-25

### Added

Consolidated from the g3 apps (media-mancer, greenside-partee, g3-stack),
and briefly published as part of the since-yanked `g3-kit`:

- `SurrealSessionPool`, an `axum_session` store on SurrealDB 3, and
  `SESSIONS_SCHEMA` for its table. Its `count` now works on SurrealDB 3 (the
  apps' copies failed to decode it).
- `AuthUser`, `SessionUser` (anonymous by default), `SessionContext`, and the
  `AuthSession`/`AuthSessionLayer` aliases.
- `require_session` with `AuthGuard`: deny by default, a `401` JSON body for
  server function calls and a redirect only for page loads.
- `#[public]` to mark a server function reachable without a session, with
  `is_public_endpoint` and `public_endpoints`.
- `#[derive(PublicRoutes)]` with `#[public]` on a `Routable` enum's pages,
  matched against the routes' own `#[route]`/`#[nest]` patterns rather than by
  parsing the path, so a catch-all `#[redirect]` can't open anything.
- `AuthGuard::for_routes`, which refuses a splash that isn't public.
