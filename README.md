# moi-crypto

Incremental SHA-256, authenticated encryption, BLAKE2b-256 and operating system randomness for binary data.

**0.5.0** for moi 2.x · [API reference](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0) · [Registry](https://moi-meta.github.io/moi-registry/?package=moi-crypto@0.5.0) · [For moi 1.1](https://github.com/moi-meta/moi-crypto/tree/v0.3.0)

Optional binary cryptography for [moi](https://github.com/moi-meta/moi) 2.x. Install with `moi add moi-crypto@0.5.0 --registry https://moi-meta.github.io/moi-registry/registry-sdk2.json`. Windows x64, Linux x64, both Mac architectures and both Android ABIs use the same format. No runtime download or added permission.

The application snippets on `main` use [moi 2.0.0 syntax](https://github.com/moi-meta/moi/blob/v2.0.0/docs/language.md). For older SDKs, use the matching package tag.

## File identity

Use the digest algorithm named by the producer. `crypto/hash` still computes BLAKE2b-256. Both functions return raw bytes. Only compare with a digest from a trusted source when checking authenticity.

```scheme
(import moi-crypto:crypto)

(def small (crypto/sha256 (string->utf8 "abc")))

(defn identify-file [path]
  (call-with-port (open-file-input-port path) crypto/sha256-port))
```

`sha256-port` reads from the current position through EOF. It leaves the port open and propagates I/O errors. The example uses `call-with-port` to close it. File reads are synchronous. For cancellation between reads, use this helper on the worker that owns the input.

```scheme
(import
  moi-crypto:crypto)

;; Run inside a worker. The caller owns the binary input port.
(defn identify [input cancelled?]
  (def buffer (make-bytevector 65536))
  (def digest (crypto/sha256-start))
  (let loop []
    (if (cancelled?)
        #f
        (let [n (get-bytevector-n! input buffer 0 (bytevector-length buffer))]
          (if (eof-object? n)
              (crypto/sha256-finish! digest)
              (begin
                (crypto/sha256-update! digest buffer 0 n)
                (loop)))))))
```

A state belongs to one thread. You can interleave independent states. Update with a whole bytevector or with an offset and byte count. Each update accepts up to 16 MiB, including an empty slice. The total is limited to 2^61 − 1 bytes. Input is consumed before return. Invalid ranges leave the state usable. Finish exactly once, or abandon the state on cancellation. No native handle or file buffer remains attached to it.

## Authenticated records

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

All targets compile the same [portable SHA-256 source](https://github.com/amosnier/sha-2/tree/565f65009bdd98267361b17d50cddd7c9beb3e6c). The upstream `sha-256.c` and `sha-256.h` are unchanged and distributed under [0BSD](LICENSE). The adapter stores a fixed-size context in Scheme, rebinding pointers on every call so a moving GC never invalidates them.

The `monocypher.c` and `monocypher.h` files come from [Monocypher 4.0.3](https://monocypher.org/download/monocypher-4.0.3.tar.gz), verified with its [SHA-512](https://monocypher.org/download/monocypher-4.0.3.tar.gz.sha512). The package uses the MIT license. Monocypher carries its own BSD-2-Clause or CC0 terms in [LICENSE](LICENSE).

Run `moi test --suite package-probe --source ../moi-crypto` from a current SDK checkout. The release probe compares one-shot, incremental and binary port results with [RFC 6234](https://www.rfc-editor.org/rfc/rfc6234) vectors, empty input and a binary fixture. It checks final blocks, ownership after GC, a 16 MiB + 1 stream, invalid calls and use after finish. It logs the median time and Chez allocation of seven checked 1 MiB digests per mode after a warmup. The port benchmark includes creation of an in-memory port and its read buffer. Input generation and disk I/O are excluded.

The probe also tests a libsodium detached AEAD fixture, BLAKE2b-256, empty and binary messages, tampering, limits and wiping. The fixture uses a zero key, nonce bytes 1 through 24, context `ctx` and plaintext `moi`. Never reuse test keys or nonces in an application.

## Public API

Select a call for its parameters, return value, examples and source. For local help use `moi api list moi-crypto`.

### `moi-crypto`

`(import moi-crypto:crypto)`

| Call | Purpose |
| --- | --- |
| [`(crypto/generate-key)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/generate-key) | Generate a fresh 32-byte key. Keep it out of application models and logs. |
| [`(crypto/hash data)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/hash) | Hash up to 16 MiB of bytes with unkeyed BLAKE2b-256. Unsuitable for passwords. |
| [`(crypto/random-bytes count)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/random-bytes) | Read 0 to 16777216 bytes from the OS random source. Raises if the source fails. |
| [`(crypto/seal key data)`<br>`(crypto/seal key data context)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/seal) | Encrypt bytes with a 32-byte key, a fresh nonce and optional authenticated context bytes. |
| [`(crypto/sha256 data)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/sha256) | Compute a SHA-256 digest of up to 16 MiB. |
| [`(crypto/sha256-port input)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/sha256-port) | Read to EOF using a reusable 64 KiB buffer. |
| [`(crypto/sha256-start)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/sha256-start) | Start an independent digest on the calling thread. |
| [`(crypto/sha256-update! state data)`<br>`(crypto/sha256-update! state data offset count)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/sha256-update!) | Append a buffer or slice with an optional offset and count. |
| [`(crypto/sha256-finish! state)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/sha256-finish!) | Return 32 digest bytes and retire the state. |
| [`(crypto/unseal key envelope)`<br>`(crypto/unseal key envelope context)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/unseal) | Authenticate and decrypt a v1 envelope with its key and the same optional context. |
| [`(crypto/wipe! buffer)`](https://moi-meta.github.io/moi/v2.14.0/#moi-crypto@0.5.0/wipe!) | Zero a mutable bytevector. Other copies may remain in memory. |
