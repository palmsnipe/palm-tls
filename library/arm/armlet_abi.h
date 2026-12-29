#ifndef PALM_TLS_ARMLET_ABI_H
#define PALM_TLS_ARMLET_ABI_H

#define PALM_TLS_ARMLET_VERSION 1
#define PALM_TLS_ARMLET_COMMAND_MULTIPLY 0
#define PALM_TLS_ARMLET_COMMAND_P256_MUL 1
#define PALM_TLS_ARMLET_COMMAND_SHA256_TRANSFORM 2
#define PALM_TLS_ARMLET_COMMAND_AES_GCM 3
#define PALM_TLS_ARMLET_COMMAND_P256_MUL2ADD 4
#define PALM_TLS_ARMLET_COMMAND_P256_MAP 5
#define PALM_TLS_ARMLET_COMMAND_P256_ORDER 6
#define PALM_TLS_ARMLET_COMMAND_P256_FIELD 7
#define PALM_TLS_ARMLET_COMMAND_P256_VALIDATE 8
/* VALIDATE: right = canonical unsigned big-endian x || y (64 bytes).
 * Header bytes 1/2 must be zero. No output bytes are written. The bridge
 * separately enforces signed-integer bounds and affine z == 1. */
#define PALM_TLS_ARMLET_P256_INVALID_POINT 0x101UL
#define PALM_TLS_ARMLET_P256_OUT_OF_RANGE 0x102UL
/* Checked diagnostics: request[1] selects multiply/square/reduce; request[2]
 * is a public iteration count in [1,255]. Inputs/output are raw big-endian
 * limbs, without Montgomery conversion. Multiply chains a <- a*b/R mod p;
 * square chains a <- a*a/R mod p; reduce chains a <- (b*R+a)/R mod p.
 * Multiply requires a,b<p; square requires a<p and ignores b. Reduction
 * requires b<p, while its low half a may be any 256-bit value (T<p*R).
 * No production wolfSSL operation dispatches this diagnostic command. */
#define PALM_TLS_ARMLET_FIELD_MULTIPLY 0
#define PALM_TLS_ARMLET_FIELD_SQUARE 1
#define PALM_TLS_ARMLET_FIELD_REDUCE 2
/* ORDER input: left = e || r || s (three unsigned big-endian 32-byte values).
 * Output = u1 || u2 || s^-1 mod n in the same format. r,s must be in [1,n).
 * This variable-time command is for public ECDSA verification values only. */
#define PALM_TLS_ARMLET_COMMAND_CHACHA_POLY 9
/* Ed25519 ref10 field elements: ten signed, big-endian 32-bit limbs.
 * Header byte 1 selects the operation. Byte 2 is reserved and must be zero. */
#define PALM_TLS_ARMLET_COMMAND_ED25519_FIELD 10
#define PALM_TLS_ARMLET_COMMAND_RSA_MULTIPLY 11
#define PALM_TLS_ARMLET_COMMAND_RSA_REDUCE 12
/* Verify public P-256 scalars. Left = u1 || u2 || r, right = two affine
 * points, as for MUL2ADD. On success output[0] is the signature match bit. */
#define PALM_TLS_ARMLET_COMMAND_P256_VERIFY 13
/* SHA-512 family compression. Left holds the eight big-endian state words.
 * Right holds request[2] consecutive 128-byte blocks. */
#define PALM_TLS_ARMLET_COMMAND_SHA512_TRANSFORM 14
#define PALM_TLS_ARMLET_SHA512_MAX_BLOCKS 4
/* HMAC with a key no longer than one SHA-256 block. Request bytes 1 and 2
 * are the key (left) and message (right) lengths in bytes. */
#define PALM_TLS_ARMLET_COMMAND_HMAC_SHA256 15
/* Public Base64 prefix. left contains input address, length, output address
 * and capacity (four big-endian words). Return the input bytes consumed and
 * write the output byte count to the first word of output. */
#define PALM_TLS_ARMLET_COMMAND_BASE64_PREFIX 16
/* One complete AES-GCM record. Header bytes 1 and 2 give the key and tag
 * lengths. The left operand holds the raw key, 96-bit nonce, big-endian
 * addresses and byte counts. The tag field supplies the expected tag on
 * open and receives the tag on seal. Right and output are private scratch. */
#define PALM_TLS_ARMLET_COMMAND_AES_GCM_RECORD 17
/* Command 18 uses the same record descriptor. INIT = 1 replaces the
 * caller-owned, word-aligned key context and processes the first record.
 * INIT = 0 reuses that context with a fresh nonce and record state. */
#define PALM_TLS_ARMLET_COMMAND_AES_GCM_CACHED_RECORD 18
/* Same key/message layout as HMAC-SHA256. The message and SHA-384
 * padding fit in one 128-byte block. Output is the 48-byte digest. */
#define PALM_TLS_ARMLET_COMMAND_HMAC_SHA384 19
#define PALM_TLS_ARMLET_HMAC_SHA384_KEY_MAX 128
#define PALM_TLS_ARMLET_HMAC_SHA384_MESSAGE_MAX 111
/* Public verification only. Header byte 1 is the width in 32-bit words
 * (64, 96 or 128), byte 2 is zero. Left = representative, right = modulus,
 * both full-width arrays of least-significant-first, big-endian 16-bit
 * TFM digits. Return the number of significant digits written to output. */
#define PALM_TLS_ARMLET_COMMAND_RSA_PUBLIC_65537 20
/* Fixed-base P-256 key generation. Header bytes 1/2 must be zero.
 * Left holds wolfSSL's 40 random bytes. Output is k || x || y, each
 * 32 bytes big endian. Reject a zero residue without writing output. */
#define PALM_TLS_ARMLET_COMMAND_P256_KEYGEN 21
/* Public PEM search. Left holds a big-endian input address and byte
 * count. Return the number of bytes before the first '-' or NUL. */
#define PALM_TLS_ARMLET_COMMAND_PEM_PREFIX 22
/* Loader only. The four-byte header is followed by five big-endian words:
 * writable scratch address, size, halfword offset list, count, target base.
 * With header byte 1 set to RELOC_BANK, the last three words instead
 * name a complete V2 group list, its halfword length and the address of
 * the five 32-bit segment pointers (zero for absent segments). Byte 2
 * stays zero. Only scratch is modified. Discard it on error. */
#define PALM_TLS_ARMLET_COMMAND_RELOCATE 23
#define PALM_TLS_ARMLET_RELOC_BANK 2
#define PALM_TLS_ARMLET_RELOC_BANKS 5
/* Header byte 1 is the key length (16 or 32), byte 2 is reserved.
 * The first 32 bytes of left hold the raw key and are erased on return.
 * A native cache starts at the next aligned address after those bytes.
 * Output holds 60 big-endian schedule words (zero padded), then H. */
#define PALM_TLS_ARMLET_COMMAND_AES_GCM_PREPARE 24
/* Outer X.509 template. The left operand has four big-endian words:
 * DER address, buffer size, start index and Palm ASNItem table address.
 * Output is scratch until success, then one (offset, content index, length)
 * triple per item. A zero content index denotes a missing field. */
#define PALM_TLS_ARMLET_COMMAND_CERT_ITEMS 25
#define PALM_TLS_ARMLET_CERT_ITEMS 32
/* Public X.509 [3] extension set. Left holds a big-endian address and
 * size. On success output contains a 32-bit count and packed entries
 * (16-bit OID offset, 8-bit OID length, critical byte, 16-bit value
 * offset and 16-bit value length). Offsets refer to content, not tags. */
#define PALM_TLS_ARMLET_COMMAND_EXTENSIONS 26
#define PALM_TLS_ARMLET_MAX_EXTENSIONS 12
#define PALM_TLS_ARMLET_EXTENSION_BYTES 8
/* Public X.509 Name. Left holds the DER address and size. Output is
 * SHA-256 of the full encoding, then two big-endian 16-bit fields
 * (header size and RDN count). Each RDN uses the extension layout
 * above with the value tag in place of the critical byte. */
#define PALM_TLS_ARMLET_COMMAND_CERT_NAME 27
#define PALM_TLS_ARMLET_MAX_RDNS 32
#define PALM_TLS_ARMLET_RDN_BYTES 8
#define PALM_TLS_ARMLET_NAME_HEADER_BYTES 36
/* Trust import uses command 25's layout with a Palm UTC struct tm at
 * left + 16. The extra output word is one only for a valid date pair.
 * Cached trust uses a list of owned PalmAnchorDates and tm at left + 4.
 * Only a complete, in-range list returns success. */
#define PALM_TLS_ARMLET_COMMAND_TRUST_ITEMS 28
#define PALM_TLS_ARMLET_TRUST_DATE_OFFSET (12 * PALM_TLS_ARMLET_CERT_ITEMS)
#define PALM_TLS_ARMLET_COMMAND_ANCHOR_DATES 29
#define PALM_TLS_ARMLET_CLOCK_BYTES 18
#define PALM_TLS_ARMLET_ANCHOR_DATE_BYTES 80
#define PALM_TLS_ARMLET_MAX_ANCHOR_DATES 512
/* SHA-2 compression in place. Header bytes 1 and 2 give the state
 * size (32 or 64 bytes) and block count. Two big-endian addresses
 * follow for the writable chaining state and complete input blocks. */
#define PALM_TLS_ARMLET_COMMAND_SHA_BLOCKS 30
#define PALM_TLS_ARMLET_GCM_SCHEDULE_BYTES 240
#define PALM_TLS_ARMLET_GCM_PREPARE_CACHE_OFFSET (PALM_TLS_ARMLET_LEFT_OFFSET + 32)
#define PALM_TLS_ARMLET_GCM_CACHE_INIT 1
#define PALM_TLS_ARMLET_GCM_CACHE_ADDRESS 84
#define PALM_TLS_ARMLET_GCM_CACHE_BYTES 756
#define PALM_TLS_ARMLET_GCM_RECORD_DECRYPT 0
#define PALM_TLS_ARMLET_GCM_RECORD_KEY 4
#define PALM_TLS_ARMLET_GCM_RECORD_NONCE 36
#define PALM_TLS_ARMLET_GCM_RECORD_INPUT 48
#define PALM_TLS_ARMLET_GCM_RECORD_OUTPUT 52
#define PALM_TLS_ARMLET_GCM_RECORD_LENGTH 56
#define PALM_TLS_ARMLET_GCM_RECORD_AAD 60
#define PALM_TLS_ARMLET_GCM_RECORD_AAD_LENGTH 64
#define PALM_TLS_ARMLET_GCM_RECORD_TAG 68
#define PALM_TLS_ARMLET_GCM_RECORD_MAX_LENGTH 0x10000UL
#define PALM_TLS_ARMLET_HMAC_KEY_MAX 64
#define PALM_TLS_ARMLET_HMAC_MESSAGE_MAX 119
/* Public RSA-4096 arithmetic. The left operand stores big-endian 32-bit
 * addresses of the two inputs and output, followed by counts of 16-bit
 * digits. Read all input digits before changing the destination. */
#define PALM_TLS_ARMLET_RSA_INPUT_A 0
#define PALM_TLS_ARMLET_RSA_INPUT_B 4
#define PALM_TLS_ARMLET_RSA_OUTPUT 8
#define PALM_TLS_ARMLET_RSA_USED_A 12
#define PALM_TLS_ARMLET_RSA_USED_B 16
#define PALM_TLS_ARMLET_RSA_MAX_DIGITS 256
#define PALM_TLS_ARMLET_ED25519_MUL 0
#define PALM_TLS_ARMLET_ED25519_SQUARE 1
#define PALM_TLS_ARMLET_ED25519_SQUARE_DOUBLE 2
#define PALM_TLS_ARMLET_ED25519_FIELD_BYTES 40
#define PALM_TLS_ARMLET_SHA256_MAX_BLOCKS 8
/* ChaCha20-Poly1305 seals or opens a whole record in one call. The left
 * operand holds these fields; the record and AAD stay in the caller's
 * buffers, passed as big-endian addresses. state is wolfSSL's ChaCha X[16],
 * as big-endian words; its block counter is ignored. The request's state
 * copy is erased before this command returns, including on errors. */
#define PALM_TLS_ARMLET_CHACHA_DECRYPT_OFFSET 0
#define PALM_TLS_ARMLET_CHACHA_STATE_OFFSET 4
#define PALM_TLS_ARMLET_CHACHA_INPUT_OFFSET 68
#define PALM_TLS_ARMLET_CHACHA_OUTPUT_OFFSET 72
#define PALM_TLS_ARMLET_CHACHA_LENGTH_OFFSET 76
#define PALM_TLS_ARMLET_CHACHA_AAD_OFFSET 80
#define PALM_TLS_ARMLET_CHACHA_AAD_LENGTH_OFFSET 84
#define PALM_TLS_ARMLET_CHACHA_TAG_OFFSET 88
#define PALM_TLS_ARMLET_CHACHA_MAX_LENGTH 0x10000UL
#define PALM_TLS_ARMLET_AES_GCM_START 0
/* Header byte 1 selects the key length (16 or 32, with zero meaning 16). */
#define PALM_TLS_ARMLET_AES_GCM_UPDATE 1
#define PALM_TLS_ARMLET_AES_GCM_FINAL 2
#define PALM_TLS_ARMLET_AES_GCM_CHUNK 512
#define PALM_TLS_ARMLET_MAX_DIGITS 264
#define PALM_TLS_ARMLET_HEADER_SIZE 4
#define PALM_TLS_ARMLET_DIGIT_BYTES (PALM_TLS_ARMLET_MAX_DIGITS * 2)
#define PALM_TLS_ARMLET_LEFT_OFFSET PALM_TLS_ARMLET_HEADER_SIZE
#define PALM_TLS_ARMLET_RIGHT_OFFSET \
    (PALM_TLS_ARMLET_LEFT_OFFSET + PALM_TLS_ARMLET_DIGIT_BYTES)
#define PALM_TLS_ARMLET_OUTPUT_OFFSET \
    (PALM_TLS_ARMLET_RIGHT_OFFSET + PALM_TLS_ARMLET_DIGIT_BYTES)
#define PALM_TLS_ARMLET_ERROR 0xffffffffUL
#define PALM_TLS_ARMLET_SUCCESS 0x100UL
#define PALM_TLS_ARMLET_P256_SUCCESS PALM_TLS_ARMLET_SUCCESS
/* Opening a record whose tag does not match; the output is untouched. */
#define PALM_TLS_ARMLET_AUTH_FAILED 0x101UL

#endif
