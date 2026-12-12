#ifndef PALM_TLS_ARMLET_H
#define PALM_TLS_ARMLET_H

#include <wolfssl/wolfcrypt/tfm.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/aes.h>

void PalmTlsArmletInitialize(DmOpenRef *libraryDbRefP);
void PalmTlsArmletShutdown(void);
UInt16 PalmTlsArmletGetStatus(void);
void PalmTlsArmletDisable(void);
int PalmTlsArmletMultiply(fp_int *leftP, fp_int *rightP, fp_int *outputP);
#if defined(PALM_WOLFSSL_WIDE_CERTS) && defined(WOLFSSL_RSA_VERIFY_ONLY)
int PalmTlsArmletRsaPublic65537(mp_int *valueP, const mp_int *exponentP,
    const mp_int *modulusP);
#endif
#ifdef HAVE_ECC
int PalmTlsArmletP256Multiply(const mp_int *scalarP, const ecc_point *pointP,
                             ecc_point *resultP, mp_int *modulusP, int map);
int PalmTlsArmletP256Map(ecc_point *pointP, mp_int *modulusP);
int PalmTlsArmletP256KeyGen(const UInt8 *sampleP, mp_int *kP, ecc_point *pubP);
int PalmTlsArmletP256Agree(const mp_int *scalarP, const ecc_point *pointP,
                           UInt8 *outputP);
int PalmTlsArmletP256Validate(const ecc_point *pointP, int *resultP);
int PalmTlsArmletP256IsPoint(const ecc_point *pointP, const mp_int *aP,
    const mp_int *bP, const mp_int *primeP, int *resultP);
int PalmTlsArmletP256OrderScalars(const mp_int *digestP, const mp_int *rP,
    const mp_int *sP, mp_int *inverseP, mp_int *u1P, mp_int *u2P,
    const mp_int *orderP);
int PalmTlsArmletP256OrderReduce(const mp_int *valueP, mp_int *resultP,
    const mp_int *orderP);
int PalmTlsArmletP256Multiply2Add(const ecc_point *leftPointP,
                                 const mp_int *leftScalarP,
                                 const ecc_point *rightPointP,
                                 const mp_int *rightScalarP,
                                 ecc_point *resultP, mp_int *modulusP);
#endif
int PalmTlsArmletSha256Transform(word32 *digestP, const byte *blockP,
                                word32 blockCount);
#ifdef PALM_WOLFSSL_WIDE_CERTS
int PalmTlsArmletSha512Transform(word64 *digestP, const byte *blockP,
                                word32 blockCount);
#endif
#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
int PalmTlsArmletHkdfSha256(const byte *keyP, word32 keyLength,
    const byte *messageP, word32 length, byte *outputP, word32 outputLength,
    int expand);
int PalmTlsArmletHkdfSha384(const byte *keyP, word32 keyLength,
    const byte *messageP, word32 length, byte *outputP, word32 outputLength,
    int expand);
#endif
int PalmTlsArmletEd25519Field(void *outputP, const void *leftP,
                            const void *rightP, word32 operation);
#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
int PalmTlsArmletAesGcmPrepare(Aes *aesP, const byte *keyP, word32 length,
                              byte *scheduleP, byte *hashP);
#endif
void PalmTlsArmletAesGcmSetKey(Aes *aesP, const byte *keyP, word32 length);
void PalmTlsArmletAesGcmFree(Aes *aesP);
int PalmTlsArmletAesGcmCrypt(Aes *aesP, byte *outputP, const byte *inputP,
                            word32 length, const byte *ivP, word32 ivLength,
                            byte *tagP, word32 tagLength, const byte *aadP,
                            word32 aadLength, int decrypt, int *resultP);
int PalmTlsArmletChaChaPolyEnabled(void);
int PalmTlsArmletChaChaPoly(const word32 *stateP, byte *outputP,
                            const byte *inputP, word32 length,
                            const byte *aadP, word32 aadLength, byte *tagP,
                            int decrypt, int *resultP);

#endif
