# Xojo demo for libgost

`GOST.xojo_code` is a Xojo module that wraps libgost through `Declare`s. Its
`RunDemo` method runs through everything the library does and returns a
report: the self-test, a Kuznyechik block checked against the GOST example,
Streebog, key generation for two parties, VKO key agreement, KDF, MGM
encryption/decryption (including a tampered message being rejected),
signatures, CTR and MAC.

## Ready-made project

`GOST_Demo/` is a complete Xojo desktop project using the module, with the
Copy Files build step already set up. Build the library (`make lib` in the
repository root), open `GOST_Demo/GOST_Demo.xojo_project` and run it. If
Xojo cannot find `libgost.dylib` for the Copy Files step, re-add it from the
repository root.

## Setup in your own project (macOS, Xojo 2020r1 or later, API 2.0)

1. Build the library in the repository root: `make lib`, which produces
   `libgost.dylib` (universal: arm64 + x86_64).
2. Create a new Desktop project and add the module with
   **File > Import…**, choosing `GOST.xojo_code`.
3. Under the macOS build settings, add a **Copy Files** build step *after*
   the Build step:
   - Destination: **Frameworks Folder**
   - Applies To: **Both** (so debug runs find the library too)
   - Add `libgost.dylib`.
4. Put a DesktopTextArea (`TextArea1`, multiline) and a DesktopButton on the
   window, and in the button's `Pressed` event:
   ```xojo
   TextArea1.Text = GOST.RunDemo
   ```
5. Run. The first line should be `libgost 1.0.0`, and the self-test should
   say `PASSED`.

The module loads the library from
`@executable_path/../Frameworks/libgost.dylib` (the `kLib` constant). If you
ship the dylib somewhere else, change that constant.

## Using the module in your own code

All binary values (keys, nonces, digests, signatures, ciphertext) are plain
Xojo `String`s holding raw bytes. Use `GOST.ToHex` to display them and
`DecodeHex` to enter them.

```xojo
Var priv, pub As String
GOST.GenerateKeyPair(priv, pub)

Var sig As String = GOST.SignMessage(priv, "hello")
If GOST.VerifyMessage(pub, "hello", sig) Then MessageBox("signature OK")

Var key As String = GOST.RandomBytes(32)
Var nonce As String = GOST.NewNonce
Var tag As String
Var ct As String = GOST.MGMEncrypt(key, nonce, "header", "secret text", tag)
Var pt As String
If GOST.MGMDecrypt(key, nonce, "header", ct, tag, pt) Then MessageBox(pt.DefineEncoding(Encodings.UTF8))
```

Errors from the library raise a `RuntimeException`, whose `ErrorNumber` is the
libgost result code (see `LIBGOST.md`). Arguments of the wrong size raise
`InvalidArgumentException`. `MGMDecrypt` and `VerifyMessage` return `False`
rather than raising when authentication fails.

## Troubleshooting

- **The app cannot find the library:** check that
  `YourApp.app/Contents/Frameworks/libgost.dylib` exists in the built app
  (right-click > Show Package Contents). The Copy Files step must apply to
  debug builds as well.
- **The library is refused at load time (code signature):** the dylib is
  ad-hoc signed, which is fine for local runs. For distribution, sign it
  with the same identity as the app.

The module and the demo project have been tested in the Xojo IDE.
