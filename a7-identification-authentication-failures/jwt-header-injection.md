# JWT Header Injection — jku & kid Key Confusion — WebGoat

**Category:** A7 Identification and Authentication Failures
**Lesson:** JWT tokens
**Sub-assignments covered:** JWT header injection via `jku`, JWT header injection via `kid`

## Objective

Both exercises share the same scenario: two accounts, **Jerry** and **Tom**. Jerry is logged in with a token that legitimately lets him delete only *his own* account. The goal is to get Jerry's session to delete **Tom's** account instead — not by stealing Tom's credentials, but by abusing how the server decides *which key* to use when verifying the JWT's signature.

## Vulnerability

A JWT's header isn't just metadata — in both of these lessons, the server lets fields *inside the token's own header* tell it how to fetch or look up the key used to verify that same token's signature. That's backwards: the header is attacker-controlled input, so if the server trusts it to decide its own verification process, the attacker can make the server verify the forged token against a key the attacker chose.

- **`jku` (JWK Set URL) injection (CWE-347 / CWE-345):** the header can specify a URL the server should fetch a JSON Web Key Set from. If the server fetches whatever URL the token claims rather than only a pinned, trusted endpoint, an attacker can host their own key set, sign a forged token with the matching private key, and point `jku` at their own server.
- **`kid` (Key ID) injection via SQL injection (CWE-89, chained into CWE-347):** the header's `kid` value is used server-side to look up the actual signing secret (e.g. `SELECT secret FROM keys WHERE kid = '<kid>'`). If that lookup concatenates the raw `kid` into a SQL query instead of parameterizing it, the attacker can inject SQL to make the query return a secret value *of their choosing* — then sign the forged token with that exact value.

---

## Part 1 — JKU Header Injection (Attacker-Hosted Key Set)

**Goal:** forge a token claiming to be `Tom` and get it accepted, so `POST /WebGoat/JWT/jku/delete` deletes Tom's account instead of Jerry's.

1. Lesson overview: Jerry's card has a working **Delete** button (his own account); Tom's also shows Delete, but the real goal is making *Jerry's forged token* authorize deleting Tom's account.

   ![Lesson overview — Jerry vs Tom, JKU endpoint](../assets/a7-identification-authentication-failures/jwt-header-injection/01-lesson-overview-jku-delete.png)

2. Replayed Jerry's **original, unmodified** token against `POST /WebGoat/JWT/jku/delete`. The server tried to verify it by fetching the key set from the `jku` URL embedded in the token's own header — and failed, because that URL points at a real AWS Cognito endpoint the lesson can't actually reach:

   ```json
   {
     "lessonCompleted": false,
     "feedback": "Not a valid JWT token, please try again",
     "output": "com.auth0.jwk.NetworkException: Cannot obtain jwks from url https://cognito-idp.us-east-1.amazonaws.com/webgoat/.well-known/jwks.json",
     "assignment": "JWTHeaderJKUEndpoint"
   }
   ```

   This confirms the server dynamically fetches *whatever URL the token's header says* — exactly the behavior to abuse.

   ![Burp — baseline request, server tries to fetch jku from Cognito and fails](../assets/a7-identification-authentication-failures/jwt-header-injection/02-burp-history-original-token-jwks-fetch-fail.png)

3. Decoded Jerry's token to see its exact structure:

   ```json
   // Header
   { "typ": "JWT", "jku": "https://cognito-idp.us-east-1.amazonaws.com/webgoat/.well-known/jwks.json", "alg": "RS256" }

   // Payload
   {
     "iss": "WebGoat Token Builder", "iat": 1524210904, "exp": 1618905304,
     "aud": "webgoat.org", "sub": "jerry@webgoat.com",
     "username": "Jerry", "Email": "jerry@webgoat.com", "Role": [ "Cat" ]
   }
   ```

   ![Decoding Jerry's original token — RS256, jku points at Cognito](../assets/a7-identification-authentication-failures/jwt-header-injection/03-jwtio-decode-original-token-jku-cognito.png)

4. Since the algorithm is `RS256` (asymmetric), generated my own RSA key pair in Burp's **JWT Editor** (`webgoat-key-1`, 2048-bit) — I control both halves, which is the whole point.

   ![Burp JWT Editor — generating an attacker-controlled RSA key pair](../assets/a7-identification-authentication-failures/jwt-header-injection/04-burp-jwteditor-generate-rsa-key.png)

5. Copied just the **public** half of that key out as a JWK (`Copy Public Key as JWK`) — this is the only part a real JWKS endpoint would ever expose.

   ![Copying the public key out as JWK](../assets/a7-identification-authentication-failures/jwt-header-injection/05-burp-jwteditor-copy-public-key-jwk.png)

6. Wrapped that public key in a standard JWKS document and saved it as `jwks.json`, then uploaded it to **WebWolf's** file host so it's reachable over HTTP, at `http://127.0.0.1:9090/WebWolf/files/pepo11/jwks.json`:

   ```json
   {
     "keys": [
       { "kty": "RSA", "e": "AQAB", "kid": "webgoat-key-1", "n": "...", "use": "sig", "alg": "RS256" }
     ]
   }
   ```

   ![The forged JWKS document, ready to host](../assets/a7-identification-authentication-failures/jwt-header-injection/06-jwks-json-hosted-file.png)

7. Confirmed the baseline request/response shape in Repeater before modifying anything.

   ![Burp Repeater — original request, unmodified](../assets/a7-identification-authentication-failures/jwt-header-injection/07-burp-repeater-original-request-baseline-jku.png)

8. Forged a new token from Jerry's payload: changed `"username"` from `Jerry` to **`Tom`**, set the header's `jku` to point at my WebWolf-hosted `jwks.json` instead of Cognito, set `kid` to `webgoat-key-1`, pushed `exp` far into the future, and signed the whole thing with my **own RSA private key** using RS256 via Burp's JWT Editor.

   ![Burp JWT Editor — forged token: jku → attacker's jwks.json, username → Tom](../assets/a7-identification-authentication-failures/jwt-header-injection/08-burp-jwteditor-sign-forged-jku-username-tom.png)

9. Sent the forged token to `POST /WebGoat/JWT/jku/delete`. The server fetched my attacker-hosted `jwks.json` (because that's what the token's own `jku` said to do), found the public key matching `kid: webgoat-key-1`, verified the signature successfully (it *was* legitimately signed — just by a key I control), and accepted `username: Tom`:

   ```json
   {"lessonCompleted":true,"feedback":"Congratulations. You have successfully completed the assignment.","assignment":"JWTHeaderJKUEndpoint","attemptWasMade":true}
   ```

   ![Burp Repeater — forged jku token accepted, Tom's account deleted](../assets/a7-identification-authentication-failures/jwt-header-injection/09-burp-repeater-jku-forged-token-success.png)

### Why It Worked

Signature verification is only meaningful if the *verifier* controls which key is checked against. Here, the server let the token itself say "fetch the key set from this URL" — so the one thing that's supposed to prove the token is trustworthy (a valid signature) was checked against a key the attacker supplied. The signature was mathematically perfect; it just proved the token came from the attacker, not from WebGoat's real signer, and nothing on the server ever checked *that*.

---

## Part 2 — KID Header Injection (SQL Injection via Key Lookup)

**Goal:** same objective (Jerry's token → delete Tom's account), but this time against `POST /WebGoat/JWT/kid/delete`, where the signing algorithm is the symmetric `HS256` and the server picks the HMAC secret by looking up the token header's `kid` value in a database.

1. Same lesson template, now targeting the `kid` endpoint.

   ![Lesson overview — Jerry vs Tom, KID endpoint](../assets/a7-identification-authentication-failures/jwt-header-injection/10-lesson-overview-kid-delete.png)

2. Decoded Jerry's original token: `alg: HS256`, and critically, the header carries `"kid": "webgoat_key"` — a plain identifier, not a key or URL. That strongly suggests the server does something like `SELECT secret FROM keys WHERE kid = '<kid>'` to resolve the actual HMAC secret server-side.

   ```json
   // Header
   { "typ": "JWT", "kid": "webgoat_key", "alg": "HS256" }

   // Payload
   {
     "iss": "WebGoat Token Builder", "iat": 1524210904, "exp": 1618905304,
     "aud": "webgoat.org", "sub": "jerry@webgoat.com",
     "username": "Jerry", "Email": "jerry@webgoat.com", "Role": [ "Cat" ]
   }
   ```

   ![Decoding Jerry's token — kid: webgoat_key hints at a server-side key lookup](../assets/a7-identification-authentication-failures/jwt-header-injection/11-tokendev-decode-original-token-kid.png)

3. Confirmed the baseline request against the `kid` endpoint before touching anything.

   ![Burp Repeater — original request, unmodified](../assets/a7-identification-authentication-failures/jwt-header-injection/12-burp-repeater-original-request-baseline-kid.png)

4. If `kid` really does feed into a SQL query unsanitized, a classic `UNION SELECT` can make that query return **any literal value I choose** instead of the real secret. First, created a symmetric key in Burp's JWT Editor matching the secret I intend to inject: the literal string `mykey` (`k` is just its base64 encoding, `bXlrZXk=`):

   ![Burp JWT Editor — creating a symmetric key for the secret "mykey"](../assets/a7-identification-authentication-failures/jwt-header-injection/13-burp-jwteditor-new-symmetric-key-mykey.png)

5. Built the forged token: payload `username` changed to **`Tom`**, `exp` pushed far into the future, and the header's `kid` replaced with a UNION-based SQL injection payload that forces the lookup query to return my chosen base64 secret from an unrelated table that's guaranteed to have rows:

   ```
   "kid": "webgoat_key' UNION SELECT 'bXlrZXk=' FROM SALARIES --"
   ```

   Signed the whole token with the `mykey` secret (`HS256`), since that's exactly what I expect the injected query to hand back to the verifier.

   ![Burp JWT Editor — kid header carrying the SQL injection payload](../assets/a7-identification-authentication-failures/jwt-header-injection/14-burp-jwteditor-sign-kid-sqli-payload.png)

6. First attempt came back as an HTTP `500` with a full stack trace — the initial injection syntax didn't match the server's actual query shape cleanly. Adjusted the payload's quoting/comment placement and re-signed.

   ![First injection attempt — 500 error, SQL syntax rejected](../assets/a7-identification-authentication-failures/jwt-header-injection/15-burp-response-500-sqli-syntax-error.png)

7. With the corrected `kid` injection, the server's key lookup query ran successfully, the `UNION SELECT` returned `bXlrZXk=` as if it were the legitimate stored secret, the server decoded it to `mykey`, verified the signature against that value — and it matched, because that's exactly what I signed with:

   ```json
   {"lessonCompleted":true,"feedback":"Congratulations. You have successfully completed the assignment.","assignment":"JWTHeaderKIDEndpoint","attemptWasMade":true}
   ```

   ![Burp Repeater — SQL-injected kid forges a valid token, Tom's account deleted](../assets/a7-identification-authentication-failures/jwt-header-injection/16-burp-repeater-kid-sqli-forged-token-success.png)

### Why It Worked

The server treated `kid` as a trusted lookup key rather than attacker-controlled input, and built a SQL query by concatenating it directly rather than parameterizing it. That turned a JWT verification step into a classic SQL injection: the `UNION SELECT` let the attacker dictate exactly what "secret" the query returns, regardless of what's actually stored for the real `webgoat_key` row. Once the attacker controls the value the server will verify against, they simply sign their forged token with that same value — the HMAC check passes because, cryptographically, it's correct; the server just verified the forged token against a secret the attacker chose, not the one WebGoat actually issued it with.

---

## Remediation

- **Never let a token's own header decide how it gets verified.** Whether it's a `jku` URL or a `kid` lookup key, the server must only ever use a fixed, pre-configured, trusted set of keys/endpoints — reduce the header's role to "which trusted key do I already have," never "go fetch/derive a key based on what I'm telling you."
- **Pin `jku` to an allow-list.** If dynamic key-set fetching is unavoidable, only ever fetch from a small, explicitly configured list of trusted hosts — reject anything else outright, regardless of what the token claims.
- **Treat `kid` as untrusted input in every query that uses it.** Use parameterized queries / prepared statements for any key-store lookup — string-concatenating a header value into SQL is the same mistake as doing it with a URL parameter, just less obvious because it's "inside" a JWT.
- **Validate `kid` against an allow-list of known identifiers** before it ever reaches a database query, independent of fixing the query itself (defense in depth).
- **Enforce the expected algorithm server-side**, never derive it from the token (ties back to the `alg: none` lesson — the same "don't let the token configure its own verification" principle applies to every header field, not just `alg`).
- **Principle of least privilege for the key-lookup database account** — even if an injection point exists, a read-only account scoped to only the keys table limits what a UNION-based attack can exfiltrate or manipulate.

## References

- [OWASP – JSON Web Token (JWT) Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [Auth0 – Critical vulnerabilities in JSON Web Token libraries](https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/)
- [PortSwigger – JWT attacks (jku, kid, and other header claims)](https://portswigger.net/web-security/jwt)
- [OWASP – SQL Injection (CWE-89)](https://cwe.mitre.org/data/definitions/89.html)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
