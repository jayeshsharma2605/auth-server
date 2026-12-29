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
