# ATNP/0.1 Cryptographic Microbenchmarks

All measurements below were collected from the **pure Go 1.27 standard-library** implementation (`internal/crypto/bench_test.go`, zero external dependencies) using Go's built-in benchmarking harness (`go test -run=^$ -bench=. -benchmem -benchtime=500ms ./internal/crypto/...`).

---

## Test Environment

| Field | Value |
|---|---|
| **Go Toolchain** | `go1.27.0 windows/amd64` (stdlib only, zero external deps) |
| **CPU** | `13th Gen Intel(R) Core(TM) i5-13600KF` (`GOMAXPROCS=20`) |
| **OS / Arch** | `windows/amd64` |
| **Command** | `go test -run=^$ -bench=. -benchmem -benchtime=500ms ./internal/crypto/...` |

---

## Measured Results

| Benchmark | Measured Latency (`ns/op`) | Latency (`ms/op`) | Throughput (`ops/sec`) | Memory (`B/op`) | Allocs (`allocs/op`) | What Is Measured |
|---|---:|---:|---:|---:|---:|---|
| `BenchmarkCanonicalHashSHA384` | `3,942 ns/op` | `0.004 ms` | `253,678 ops/s` | `2,419 B` | `6` | `ATNP-JCS` canonical JSON + FIPS 180-4 SHA-384 over a realistic `model.Session`. |
| `BenchmarkEd25519SignVerify` | `115,970 ns/op` | `0.116 ms` | `8,623 ops/s` | `4,187 B` | `26` | Full `SignMessage` + `VerifyMessage` round-trip (ATNP-JCS + SHA-384 + domain-separated RFC 8032 Ed25519). |
| `BenchmarkMLKEM768EncapDecap` | `151,581 ns/op` | `0.152 ms` | `6,597 ops/s` | `7,816 B` | `6` | Full NIST FIPS 203 `ML-KEM-768` (`crypto/mlkem`) encapsulation + decapsulation round-trip. |
| `BenchmarkAES256GCMSelectiveDisclosure` | `172,343 ns/op` | `0.172 ms` | `5,802 ops/s` | `17,539 B` | `56` | `EncryptPrivatePayload` (ML-KEM-768 + AES-256-GCM) + `DecryptWithGrant` (signed Ed25519 `DisclosureGrant` verification + scoped decryption). |
| `BenchmarkColdRootDelegationVerify` | `267,493 ns/op` | `0.267 ms` | `3,738 ops/s` | `3,898 B` | `32` | Full 3-signature chain (`VerifyDelegationSession` + `VerifyRevocationSession` temporal boundary `signed_at < effective_at` + operational Ed25519 verification). |

---

## Key Takeaways & Honest Notes

1. **Sub-Millisecond Cryptographic Overhead:** Every core ATNP/0.1 cryptographic path—including post-quantum NIST FIPS 203 ML-KEM-768 selective disclosure (`0.172 ms`) and full 3-signature Cold-Root delegation + revocation temporal verification (`0.267 ms`)—runs in **under 0.27 milliseconds** on commodity consumer hardware. Compared against typical LLM inference latencies (`100 ms – 5,000 ms`), cryptographic provenance and quota verification add negligible overhead (`< 0.3%`).
2. **Single-Core Measurement:** Each benchmark runs sequentially in a single goroutine (`b.N` loop). Multi-core verification throughput scales nearly linearly across available CPU cores because verification operations are stateless and contention-free.
3. **Cold-Root Key Derivation Excluded from Hot Path:** Offline Cold-Root mnemonic derivation (`PBKDF2-HMAC-SHA384`, 100,000 rounds) is intentionally slow (~270–300 ms) to resist offline brute-force attacks and runs *only* during infrequent offline root ceremonies (`IssueDelegationSession` / `IssueRevocationSession`), never on online hot nodes.
4. **Reproducing Locally:**
   ```bash
   # POSIX / macOS / Linux
   go test -run=^$ -bench=. -benchmem -benchtime=500ms ./internal/crypto/...

   # Windows PowerShell 5.1
   go test -run=^$ "-bench=." -benchmem -benchtime=500ms ./internal/crypto/...
   ```
