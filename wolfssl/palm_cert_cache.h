/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PALM_TLS_CERT_CACHE_H
#define PALM_TLS_CERT_CACHE_H

/* Shared by the Palm slot and the synchronous wolfSSL verifier. Only
 * SHA-256 digests of successful public signature checks live here. */
#define PALM_CERT_SIGNATURE_CACHE_SIZE 4
typedef struct PalmTlsCertCache {
    unsigned char signatures[PALM_CERT_SIGNATURE_CACHE_SIZE][32];
    unsigned char count;
    unsigned char next;
} PalmTlsCertCache;

#ifdef PALM_WOLFSSL_SLOT_CERT_CACHE
struct WOLFSSL_CERT_MANAGER;
void PalmTlsBindCertCache(struct WOLFSSL_CERT_MANAGER *managerP,
                          PalmTlsCertCache *cacheP);
#endif

#endif
