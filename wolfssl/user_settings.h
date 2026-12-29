/* SPDX-License-Identifier: GPL-3.0-or-later */

#ifndef PALM_WOLFSSL_USER_SETTINGS_H
#define PALM_WOLFSSL_USER_SETTINGS_H

/* Palm OS 68K uses a 16-bit int and a 32-bit long. */
#define WC_16BIT_CPU
#define BIG_ENDIAN_ORDER
#define WOLFSSL_USER_IO
#define SINGLE_THREADED
#define WOLFSSL_PALM_STATELESS_INIT
#define PALM_WOLFSSL_VERIFY_PROFILE
#define PALM_WOLFSSL_HANDSHAKE_PROFILE
#define PALM_WOLFSSL_PUBLIC_CA_PEM
/* Public PEM scan/decode is independent of the parsed TLS 1.3 anchor cache.
 * The TLS 1.3 bridge itself is built with WIDE_CERTS only. */
#if (defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)) || \
    (defined(PALM_WOLFSSL_TLS12_ONLY) && defined(PALM_WOLFSSL_ENABLE_ARMLET_MATH))
#define PALM_WOLFSSL_ARM_PEM
#endif
#ifndef PALM_WOLFSSL_DISABLE_FAST_HEX
#define PALM_WOLFSSL_FAST_HEX
#endif
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_SIG_WRAPPER
#define WOLFSSL_SMALL_STACK
#define WOLFSSL_SMALL_CERT_VERIFY
#define WOLFSSL_NO_SOCK
#define XMALLOC_OVERRIDE
/* GCC's ISO-C `inline` semantics can leave unresolved helpers at -Os on the
 * m68k toolchain.  GNU inline semantics keep wolfCrypt's static helpers local. */
#define WC_INLINE __inline__

/* Palm-owned heap, entropy, and wall-clock adapters. */
#ifndef __ASSEMBLER__
#include "../library/include/palm_tls.h"
#include <time.h>
extern void *WolfPalmMalloc(unsigned long size);
extern void WolfPalmFree(void *pointer);
extern void *WolfPalmRealloc(void *pointer, unsigned long size);
extern int WolfPalmRandomBlock(unsigned char *output, unsigned long size);
#ifdef PALM_WOLFSSL_BROWSER
extern int PalmTlsParseIpv4(const char *text, unsigned char *address);
#endif
extern void PalmTlsVerifyProfileEnter(unsigned short phase);
extern void PalmTlsVerifyProfileLeave(void);
extern void PalmTlsHandshakeProfileEnter(unsigned short phase);
extern void PalmTlsHandshakeProfileLeave(void);
extern void PalmTlsSignatureSourceEnter(unsigned short source);
extern void PalmTlsEcdheProfileEnter(unsigned short phase);
extern void PalmTlsEcdheProfileLeave(void);
extern void PalmTlsTrustProfileEnter(unsigned short phase);
extern void PalmTlsTrustProfileLeave(void);
#ifdef PALM_WOLFSSL_PARSED_CA_CACHE
extern const unsigned long *PalmTlsArmletCertItems(const unsigned char *,
    unsigned long, unsigned long, const unsigned char *, int *);
extern int PalmTlsArmletAnchorDates(const void *);
extern int PalmTlsArmletExtensions(const unsigned char *, unsigned long,
    void *, unsigned long);
extern const void *PalmTlsArmletCertName(const unsigned char *, unsigned long,
    unsigned char *);
extern int PalmTlsArmletCertHash(const unsigned char *, unsigned long,
    unsigned char *);
#endif
#ifdef PALM_WOLFSSL_ARM_PEM
extern unsigned long PalmTlsArmletPemPrefix(const unsigned char *, unsigned long);
extern unsigned long PalmTlsArmletBase64Prefix(const unsigned char *, unsigned long,
    unsigned char *, unsigned long, unsigned long *);
#endif
#endif
#define XMALLOC(size, heap, type) WolfPalmMalloc((unsigned long)(size))
#define XFREE(pointer, heap, type) WolfPalmFree(pointer)
#define XREALLOC(pointer, size, heap, type) \
    WolfPalmRealloc((pointer), (unsigned long)(size))
#define NO_DEV_RANDOM
#define CUSTOM_RAND_GENERATE_BLOCK WolfPalmRandomBlock
#define TIME_OVERRIDES
#define HAVE_TIME_T_TYPE
#define HAVE_TM_TYPE
#define XTIME WolfPalmTime
#define XGMTIME WolfPalmGmtime

/* Client-only TLS. The toolchain builds compact per-protocol archives. */
#define NO_WOLFSSL_SERVER
/* TLS 1.2 must send an empty Certificate when the server requests one
 * and we have no client identity (RFC 5246 section 7.4.6). */
#ifdef PALM_WOLFSSL_TLS11_ONLY
#define WOLFSSL_NO_CLIENT_AUTH
#endif
#if defined(WOLFSSL_NO_TLS12) || defined(PALM_WOLFSSL_BROWSER)
#define HAVE_ALPN
#define WOLFSSL_TLS_READ_AHEAD
/* Palm's wolfSSL build uses 16-bit int. Keep speculative reads below INT_MAX. */
#define WOLFSSL_MAX_READ_AHEAD_SZ 0x7fffUL
#define HAVE_ED25519
#define WOLFSSL_SHA512
#define WOLFSSL_PALM_16BIT_INT64
#define USE_SLOW_SHA512
#define WOLFSSL_CERT_GEN
#define WOLFSSL_ALWAYS_VERIFY_CB
#endif
#ifndef PALM_WOLFSSL_TLS11_ONLY
#define NO_OLD_TLS
#endif
#if !defined(PALM_WOLFSSL_TLS12_ONLY) && \
    !defined(PALM_WOLFSSL_TLS11_ONLY)
#define WOLFSSL_TLS13
#endif
#ifdef PALM_WOLFSSL_68K_X25519
#define HAVE_CURVE25519
#endif
#define HAVE_HKDF
#define WC_RSA_PSS
#define HAVE_TLS_EXTENSIONS
#ifndef PALM_WOLFSSL_TLS11_ONLY
#define HAVE_SUPPORTED_CURVES
#endif
#define HAVE_SNI
#define HAVE_EXTENDED_MASTER
#define HAVE_SERVER_RENEGOTIATION_INFO
#define WOLFSSL_ALT_CERT_CHAINS
#define WOLFSSL_TRUST_PEER_CERT
#define MICRO_SESSION_CACHE
#define SESSION_CACHE_DYNAMIC_MEM
#define HAVE_SESSION_TICKET
#define NO_PSK
#define WOLFSSL_ASN_TEMPLATE

/* P-256 ECDHE/ECDSA + AES-128-GCM + SHA-256 for Hattiwatt/Cloudflare. */
#define HAVE_HASHDRBG
#define WC_RESEED_INTERVAL 0xFFFFFFFFUL
#define MP_16BIT
#define USE_FAST_MATH
#define TFM_TIMING_RESISTANT
/* TLS 1.1's legacy hashes and the 68K control path running through ARM PACE
 * can receive odd-aligned record buffers. Keep wolfSSL's copy fallback on
 * those builds without changing the native 68K TLS 1.2/1.3 engine layout. */
#if defined(PALM_WOLFSSL_ENABLE_ARMLET_MATH) || \
    defined(PALM_WOLFSSL_TLS11_ONLY)
#define WOLFSSL_USE_ALIGN
#endif
#ifdef PALM_WOLFSSL_ENABLE_ARMLET_MATH
#define PALM_WOLFSSL_ARMLET_MATH
#endif
#if defined(PALM_WOLFSSL_ARMLET_MATH) && defined(PALM_WOLFSSL_WIDE_CERTS) && \
    defined(WOLFSSL_NO_TLS12) && !defined(PALM_WOLFSSL_BROWSER) && \
    !defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(WOLFSSL_ASYNC_REINVOKE) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_DEBUG_TLS) && \
    !defined(__ASSEMBLER__)
#define PALM_WOLFSSL_ARM_TRANSCRIPT
extern int PalmTlsArmletHashSnapshot(const void *, const void *, unsigned long,
    unsigned long, unsigned short, unsigned char *);
extern int PalmTlsArmletHkdfSha256(const unsigned char *, unsigned long,
    const unsigned char *, unsigned long, unsigned char *, unsigned long, int);
extern int PalmTlsArmletHkdfSha384(const unsigned char *, unsigned long,
    const unsigned char *, unsigned long, unsigned char *, unsigned long, int);
extern int PalmTlsArmletExpandLabel(unsigned short, unsigned char *, unsigned long,
    const unsigned char *, unsigned long, const unsigned char *, unsigned long,
    const unsigned char *, unsigned long, const unsigned char *, unsigned long);
#endif
#if defined(PALM_WOLFSSL_BROWSER) && !defined(PALM_WOLFSSL_WIDE_CERTS)
#define PALM_WOLFSSL_WIDE_CERTS
#endif
#ifndef PALM_WOLFSSL_TLS11_ONLY
#define HAVE_ECC
#define ECC_USER_CURVES
#undef NO_ECC256
#define TFM_ECC256
#ifdef PALM_WOLFSSL_WIDE_CERTS
#define HAVE_ECC384
#define TFM_ECC384
#elif defined(PALM_WOLFSSL_TLS12_ONLY) && defined(PALM_WOLFSSL_ENABLE_ARMLET_MATH)
/* Allow SHA-384 issuer signatures with the existing P-256/AES-128
 * handshake. The 16-bit host needs word64 for the SHA-384 fallback. */
#define WOLFSSL_PALM_16BIT_INT64
#define USE_SLOW_SHA512
#define NO_AES_256
#endif
/* TFM needs twice the modulus width. ARM TLS 1.2 also needs RSA-4096
 * and SHA-384 for issuer signatures, independently of P-384. */
#if defined(PALM_WOLFSSL_WIDE_CERTS) || \
    (defined(PALM_WOLFSSL_TLS12_ONLY) && defined(PALM_WOLFSSL_ENABLE_ARMLET_MATH))
#define WOLFSSL_SHA384
#define PALM_WOLFSSL_RSA4096
#define FP_MAX_BITS 8192
#endif
/* The native P-256 bridge precedes the Shamir fallback for P-384. */
#if !defined(PALM_WOLFSSL_ENABLE_ARMLET_MATH) || defined(PALM_WOLFSSL_WIDE_CERTS)
#define ECC_SHAMIR
#endif
#define ECC_TIMING_RESISTANT
#define NO_ECC_SIGN
#else
#define NO_ECC
#endif
#define WOLFSSL_NO_ASM
#define HAVE_AESGCM
/* The ARM TLS 1.3 engine also offers ChaCha20-Poly1305, run by the ARMlet,
 * when the ARMlet's own test passes. */
#if defined(PALM_WOLFSSL_ENABLE_ARMLET_MATH) && \
    (defined(WOLFSSL_NO_TLS12) || defined(PALM_WOLFSSL_BROWSER))
#define HAVE_CHACHA
#define HAVE_POLY1305
#endif
#define GCM_SMALL
#ifndef PALM_WOLFSSL_TLS11_ONLY
#define NO_AES_CBC
#endif
#undef NO_SHA256

/* Parse and verify RSA-signed certificates without enabling RSA key exchange,
 * signing, or private-key operations. Public sites such as google.com use an
 * ECDSA leaf whose issuing chain is RSA-signed. */
#ifdef PALM_WOLFSSL_TLS11_ONLY
#define WOLFSSL_RSA_PUBLIC_ONLY
#define WOLFSSL_STATIC_RSA
#else
#define WOLFSSL_RSA_VERIFY_ONLY
#if defined(PALM_WOLFSSL_TLS12_ONLY) && defined(PALM_WOLFSSL_RSA4096)
/* Omit the six unused private-key integers from the larger RSA key. */
#define WOLFSSL_RSA_PUBLIC_ONLY
#endif
#endif
#define NO_DH
#ifndef PALM_WOLFSSL_TLS11_ONLY
#define NO_SHA
#endif
#if !defined(WOLFSSL_NO_TLS12) && !defined(PALM_WOLFSSL_BROWSER)
#define NO_SHA512
#endif
#define NO_DSA
#define NO_RC4
#define NO_MD4
#ifndef PALM_WOLFSSL_TLS11_ONLY
#define NO_MD5
#endif
#define NO_DES3
#define NO_DES3_TLS_SUITES
#define NO_PWDBASED
#define WOLFSSL_NO_SHAKE128
#define WOLFSSL_NO_SHAKE256
#define NO_ERROR_STRINGS

#endif
