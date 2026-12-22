# moi-crypto

Authenticated encryption, BLAKE2b-256 and operating system randomness for binary data.

**0.4.0** for moi 2.0.0-beta.1 · [API reference](https://moi-meta.github.io/moi/v2.0.0-beta.1/#moi-crypto@0.4.0) · [Registry](https://moi-meta.github.io/moi-registry/?package=moi-crypto@0.4.0) · [For moi 1.1](https://github.com/moi-meta/moi-crypto/tree/v0.3.0)

Optional binary cryptography for [moi](https://github.com/moi-meta/moi) 2.0.0-beta.1. Install with `moi add moi-crypto@0.4.0`. Windows x64, Linux x64, both Mac architectures and both Android ABIs use the same format. No runtime download or added permission.

The application snippets on `main` use [moi 2.0.0-beta.1 syntax](https://github.com/moi-meta/moi/blob/v2.0.0-beta.1/docs/language.md). For older SDKs, use the matching package tag.

```scheme
(import moi-crypto:crypto)

(defn round-trip [bytes]
  (let [key (crypto/generate-key) context (string->utf8 "notes/v1")]
    (dynamic-wind
      (fn [] #f)
      (fn []
        (let [sealed (crypto/seal key bytes context)]
          (crypto/unseal key sealed context)))
      (fn [] (crypto/wipe! key)))))
```

Generate a 32-byte key once per data set. For persistence, use the separate [credential store](https://github.com/moi-meta/moi-secure-storage) and plan for key loss. Never derive keys by hashing passwords. Put operations in a worker for large inputs and return only public results. Keep secrets and decrypted data out of events, model history, inspectors, exceptions and diagnostics. Do not share mutable buffers across workers.

- `random-bytes` accepts 0 to 16777216. It uses BCryptGenRandom on Windows and reads the OS random device elsewhere. Failure raises an error with no weak fallback. `generate-key` requests 32 bytes.
- `hash` returns the 32-byte unkeyed [BLAKE2b](https://monocypher.org/manual/blake2b) digest. Use it for checksums. Anyone able to change a file can also replace its checksum.
- `seal` and `unseal` take a key, bytes and optional authenticated context bytes (empty by default). [XChaCha20-Poly1305](https://monocypher.org/manual/aead) uses an internally generated nonce. Format v1 is byte 1, 24 nonce bytes, 16 tag bytes and ciphertext. The context must match exactly and travels separately. Bind a record ID or protocol to prevent substitution. Plaintext and context each have a 16 MiB limit. `unseal` returns bytes, including an empty bytevector on authenticated empty input, or #f on malformed data or authentication failure. Bad argument types, limits and key lengths raise errors.
- `wipe!` overwrites the supplied mutable bytevector. Earlier copies, GC moves, OS buffers and crash dumps may retain bytes. Encryption exposes length and cannot prevent rollback, replay, compromise of the process or loss of the key. Retain the reader for v1 until verified data has migrated to any future version. No automatic rewriting.

## Source and verification

The two upstream files in native/ come from [Monocypher 4.0.3](https://monocypher.org/download/monocypher-4.0.3.tar.gz), verified with its [SHA-512](https://monocypher.org/download/monocypher-4.0.3.tar.gz.sha512). The package uses the MIT license. Monocypher carries its own BSD-2-Clause or CC0 terms in [LICENSE](LICENSE).

Run `moi test --suite package-probe --source ../moi-crypto` from SDK 2.0.0-beta.1. It tests a libsodium detached AEAD fixture, BLAKE2b-256, empty and binary messages, tampering, limits and wiping. The fixture uses a zero key, nonce bytes 1 through 24, context `ctx` and plaintext `moi`. Never reuse test keys or nonces in an application.

## Public API

Select a call for its parameters, return value, examples and source. For local help use `moi api list moi-crypto`.

### `moi-crypto`

`(import moi-crypto:crypto)`

| Call | Purpose |
| --- | --- |
| [`(crypto/generate-key)`](https://moi-meta.github.io/moi/v2.0.0-beta.1/#moi-crypto@0.4.0/generate-key) | Generate a fresh 32-byte key. Keep it out of application models and logs. |
| [`(crypto/hash data)`](https://moi-meta.github.io/moi/v2.0.0-beta.1/#moi-crypto@0.4.0/hash) | Hash up to 16 MiB of bytes with unkeyed BLAKE2b-256. Unsuitable for passwords. |
| [`(crypto/random-bytes count)`](https://moi-meta.github.io/moi/v2.0.0-beta.1/#moi-crypto@0.4.0/random-bytes) | Read 0 to 16777216 bytes from the OS random source. Raises if the source fails. |
| [`(crypto/seal key data)`<br>`(crypto/seal key data context)`](https://moi-meta.github.io/moi/v2.0.0-beta.1/#moi-crypto@0.4.0/seal) | Encrypt bytes with a 32-byte key, a fresh nonce and optional authenticated context bytes. |
| [`(crypto/unseal key envelope)`<br>`(crypto/unseal key envelope context)`](https://moi-meta.github.io/moi/v2.0.0-beta.1/#moi-crypto@0.4.0/unseal) | Authenticate and decrypt a v1 envelope with its key and the same optional context. |
| [`(crypto/wipe! buffer)`](https://moi-meta.github.io/moi/v2.0.0-beta.1/#moi-crypto@0.4.0/wipe!) | Zero a mutable bytevector. Other copies may remain in memory. |
