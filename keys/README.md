# Token signing keys (this folder is git-ignored except this file)

auth-server signs every token with the RSA private key in `auth-server-signing.p12`.
The alias is the key id (`kid`) in every token header and in /oauth2/jwks.

Create a new keystore (password goes into local.properties as app.auth-server.signing-key.password,
or the SIGNING_KEY_PASSWORD environment variable - never into Git):

    keytool -genkeypair -alias auth-server-2026 -keyalg RSA -keysize 2048 -validity 730 \
      -storetype PKCS12 -keystore keys/auth-server-signing.p12 \
      -dname "CN=auth-server token signing"

In production, mount the keystore from a secret store and set SIGNING_KEY_LOCATION,
SIGNING_KEY_ALIAS and SIGNING_KEY_PASSWORD.

## Rotating the key (no token fails during the change)

1. Add a NEW key to the same keystore, with a new alias:

       keytool -genkeypair -alias auth-server-2027 -keyalg RSA -keysize 2048 -validity 730 \
         -storetype PKCS12 -keystore keys/auth-server-signing.p12 \
         -dname "CN=auth-server token signing"

2. Sign with the new key, keep publishing the old public key, and restart:

       app.auth-server.signing-key.alias=auth-server-2027
       app.auth-server.signing-key.previous-aliases=auth-server-2026

   /oauth2/jwks now lists both keys. New tokens carry kid=auth-server-2027; older tokens
   (kid=auth-server-2026) still verify everywhere.

3. When the longest-lived old token has expired (the longest access-token TTL; refresh tokens
   are not JWTs and are not affected), empty previous-aliases, restart, and delete the old
   alias from the keystore:

       keytool -delete -alias auth-server-2026 -keystore keys/auth-server-signing.p12
