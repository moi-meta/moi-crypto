# moi-crypto

Use [moi-crypto 0.2.0](https://github.com/moi-meta/moi-crypto/tree/v0.2.0) with [moi 0.85](https://github.com/moi-meta/moi/blob/v0.85.0/docs/sdk-upgrades.md). The catalog also admits 1.0.0-rc.1, 1.0.0-rc.2 and stable 1.0.x. For an older SDK, keep [0.1.0](https://github.com/moi-meta/moi-crypto/tree/v0.1.0) and its original pins.

Optional binary cryptography for [moi](https://github.com/moi-meta/moi) 0.85.0 to 1.0.x. Install with `moi add moi-crypto@0.2.0`. Windows x64, Linux x64, both Mac architectures and both Android ABIs use the same format. No runtime download or added permission.

The application snippets on `main` use [moi 0.85.0 syntax](https://github.com/moi-meta/moi/blob/v0.85.0/docs/language.md). For older SDKs, use the matching package tag.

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

Run `moi test --suite package-probe --source ../moi-crypto` from SDK 0.85.0 or later. It tests a libsodium detached AEAD fixture, BLAKE2b-256, empty and binary messages, tampering, limits and wiping. The fixture uses a zero key, nonce bytes 1 through 24, context `ctx` and plaintext `moi`. Never reuse test keys or nonces in an application.
