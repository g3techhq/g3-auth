# Native sign-in: Google on iOS, Apple on Android

The apps' UI is a WebView (WKWebView on iOS, Chromium on Android). Google
refuses OAuth inside an embedded WebView, and Apple has no account to offer on
Android, so these two flows run outside the WebView and post their result to
the same server endpoints the web and the other platform already use. Sessions
are created by the same code, with the same replay protection.

| | Web | Android | iOS |
| --- | --- | --- | --- |
| Google | OpenID Connect redirect, ID token posted back | Credential Manager | **`ASWebAuthenticationSession`, iOS OAuth client, code + PKCE** |
| Apple | Apple JS redirect | **Custom Tab + App Link handoff** | `ASAuthorizationController` sheet |

## Google on iOS

1. `GoogleSignIn` asks `GOOGLE_PREPARE_PATH` for a single-use nonce, as on the
   web and Android.
2. g3-native-plugins opens Google's authorization endpoint in an
   `ASWebAuthenticationSession` with the app's **iOS** OAuth client:
   `response_type=code`, `scope=openid email profile`, PKCE (S256), a random
   `state`, and the nonce. The redirect is the reversed client id,
   `com.googleusercontent.apps.<id>:/oauth2redirect`; the session catches it
   itself, so no `CFBundleURLTypes` entry is needed.
3. The plugin checks `state`, then exchanges the code at
   `https://oauth2.googleapis.com/token` with the PKCE verifier (an iOS client
   has no secret) and returns the ID token.
4. `GoogleSignIn` posts the token to `GOOGLE_CALLBACK_PATH` with
   `Accept: application/json`, exactly as Android does. The server verifies
   the signature, issuer, expiry and an audience of **either** the web client
   or the iOS client (`GoogleConfig::ios_client_id` / `GOOGLE_IOS_CLIENT_ID`),
   then consumes the nonce. A replayed token finds no nonce and is refused.

Both clients must be in the same Google Cloud project, so an account has the
same `sub` whichever platform it signs in on.

### Why not the GoogleSignIn-iOS SDK

The SDK does the same thing (it is AppAuth on `ASWebAuthenticationSession`)
and would save about 150 lines of Swift, but:

- It is a remote Swift package with three transitive packages (AppAuth,
  GTMAppAuth, GTMSessionFetcher). `dx` builds this repo's Swift package from a
  copy, per enabled feature set; adding remote dependencies there means network
  resolution inside every app build and more binary for one button.
- Its setup expects `GIDClientID` and a URL type in the app's `Info.plist` and
  a `GIDSignIn.sharedInstance.handle(url)` call in the app delegate, which `dx`
  owns.
- The plugin needs only the ID token; the SDK's token refresh, scopes
  management and keychain storage are unused here.

The cost of rolling our own is owning the PKCE and redirect checks; they are
small, use only system frameworks (CryptoKit, AuthenticationServices), and
have source tests.

## Apple on Android

```
app                         server                          browser (Custom Tab)        Apple
 | POST prepare {handoff}  ->|                                                            
 |<- state, nonce,           | apple_challenge{state, nonce,                              
 |   handoff{start_url,      |   handoff_secret}                                          
 |   return_url, secret}     |                                                            
 | open start_url ---------------------------------------->| GET /apple_signin_start      
 |                           |<--------------------------- |                              
 |                           | handoff challenge? set      |                              
 |                           | apple_state cookie, 303 --> | ------------------------->  |
 |                           |                             |      user signs in          |
 |                           |<----- form_post code, id_token, state (+ cookie) -------- |
 |                           | csrf double submit, consume |                              
 |                           | challenge, verify (as web), |                              
 |                           | find/link account; NO       |                              
 |                           | browser session; store      |                              
 |                           | apple_handoff{code, secret} |                              
 |                           |-- page: "Return to the app" |                              
 |<--- App Link <origin>/open?g3_apple_handoff=<code> ---- | (tap)                        
 | POST /apple_signin_handoff {code, secret}, no Origin -> |                              
 |<- session cookie + AppleSignedIn                        |                              
```

- **Reused:** the Services ID, the web return URL
  (`<APP_ORIGIN>/api/v1/apple_signin_callback`), the challenge table and its
  ten-minute single-use `state`/`nonce`, the `apple_state` double-submit
  cookie, the token verification and code exchange, and guest-account linking
  (`prepare` records who was signed in under the `state`, from the app's own
  session).
- **The code alone is useless.** It is redeemed only together with the
  handoff secret, which the server gave the app in the prepare response and
  which never enters the browser. That defeats both a link that reaches the
  wrong app and the phishing variant where an attacker prepares an attempt and
  sends a victim the start URL: the victim's sign-in is stored under the
  attacker's secret, but the code only ever reaches the victim's device.
- **The start path only serves handoff challenges.** Setting the
  `apple_state` cookie for a web challenge would let any page plant the cookie
  that the web flow's login-CSRF check depends on. A handoff challenge never
  creates a browser session, so planting its cookie gains nothing.
- **The redeem path refuses requests with an `Origin`**, as a browser always
  sends on a cross-origin POST, so a page cannot log a visitor's browser into
  an account whose code and secret it holds. The app's HTTP client sends none.
- **A button, not a redirect, returns to the app.** Chrome opens an App Link
  in its app on a tap; a server redirect without a gesture may load it as a
  page, and the code would land in the browser. One extra tap is the price.
- **Ending the attempt:** the Kotlin plugin settles on the first resume of the
  Activity after the tab hid it. A matching `onNewIntent` (delivered before
  `onResume` to dx's `singleTask` Activity) is the result; anything else
  (closing the tab, Back) is a cancellation.

### Failure modes (all fail safe: nobody is signed in)

- App Link not verified on the device: the button opens `/open?…` as a web
  page (g3-brand redirects it to `/site/`) and the app reports cancellation.
- The process is killed while the tab is open: the secret is gone with it.
- Android recreates the Activity while the tab is open: the attempt ends.
- Five minutes between Apple's post and the app collecting: the handoff
  expires.

## What was verified

See the branch's PR description for what was run where; neither native flow
has been exercised end to end against Google or Apple yet.
