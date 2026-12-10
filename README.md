# appcloner-track-b

Runtime recon harness for **App Cloner 4.0.10** reverse-engineering (Track B).

Runs the app on a rooted x86_64 Android emulator in **GitHub Actions** (public repo =
free unlimited) under **Frida**, and traces:

- the native anti-emulator / anti-frida checks (which one fires, in what order),
- the LSParanoid `com.applisto.appcloner.ha.a(id, …)` dispatch sequence,
- every signer read (`getPackageInfo`, `MessageDigest`, `Arrays.equals`),

so the signer-identity self-destruct (`SKO 2002 ApplicationUtils.fail`) and the engine
can be observed empirically — static enumeration is blocked because the strings are
LSParanoid-encrypted.

## The APK is committed encrypted
`app/original-4.0.10.apk.enc` is the original APK encrypted with AES-256-CBC
(`openssl enc -aes-256-cbc -pbkdf2 -iter 200000`). It is useless without the key, so the
proprietary binary is never published in usable form. The CI decrypts it at runtime from
the repo **secret `APK_DECRYPT_KEY`**.

### One-time setup
1. Repo → Settings → Secrets and variables → Actions → New repository secret
   - Name: `APK_DECRYPT_KEY`
   - Value: the 64-hex key (held off-repo on the build box).
2. Actions → **frida-trace** → Run workflow.

## Status
Iteration-1 **recon**. Against DexProtector there is no published bypass; the first run is
expected to *map* the check that stops us (read the `frida-trace-log` artifact), then
`frida/trace.js` is iterated. Not a guaranteed engine dump.

Files: `.github/workflows/frida-trace.yml`, `frida/trace.js`, `app/original-4.0.10.apk.enc`.
