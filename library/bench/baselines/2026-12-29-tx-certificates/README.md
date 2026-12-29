# Palm TX certificate checks against 0.1.19

The published Full ARM PRC and the local build used fresh copies of one
Cloudpilot TX session at 100 MIPS with native networking. Both ran the
same handshake workload with the same server certificate, RSA-2048
intermediate and single RSA-4096 trust anchor. Each benchmark app
carried the ARM image from the corresponding library.

[Five samples per case](samples.csv) give these medians in milliseconds.
Palm ticks have 10 ms resolution. The timings include context setup and
trust loading and exclude engine load and TCP setup.

| Handshake | 0.1.19 | Candidate |
| --- | ---: | ---: |
| TLS 1.2 full, signature reuse disabled | 150 | 150 |
| TLS 1.2 full, repeated chain, reuse allowed | 150 | 110 |
| TLS 1.3 full, cold | 170 | 170 |
| TLS 1.3 full, warm context | 90 | 100 |
| TLS 1.3 resumed | 50 | 50 |

The repeated TLS 1.2 case saved four ticks (27%). The warm TLS 1.3
median rose by one tick. Timing ranges overlapped. The other medians
held steady. The candidate Full PRC grew from 725,221 to 731,983 bytes.

## Repeating the checks

Use the [handshake runner](../../README.md) with
`--anchors 1 --rsa-chain 4096 --runs 1` and the same fixture for both
builds. The server negotiated ECDHE-ECDSA-AES128-GCM-SHA256 for TLS 1.2
and TLS_CHACHA20_POLY1305_SHA256 for TLS 1.3. The server confirmed 13
full and one resumed TLS 1.2 connection and 20 full and 10 resumed
TLS 1.3 samples in each run.

For a second fixture add `--issuer-hash sha384`. This keeps SHA-256 on
the leaf and changes the intermediate signature. The candidate passed
both protocols. Its TLS 1.2 full median went from 140 to 130 ms with
reuse enabled. Only the SHA-256 signature is eligible for reuse.

Separate root-only tests used SHA-384 throughout the chain. The old
TLS 1.2 engine returned `HASH_TYPE_E` (`-232`) before SHA-384 support.
The candidate accepted valid chains with RSA-2048, RSA-3072 and RSA-4096
roots. A missing intermediate or an untrusted issuer returned `-188`,
an invalid signature returned `-155` and a wrong hostname returned `-322`.
