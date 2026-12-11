/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

typedef struct {
    UInt8 iv[12], ciphertext[1024], tag[16];
} Record;

#include "record-vectors.inc"

typedef struct {
    Aes aes;
    UInt8 output[BATCH][1024], tags[BATCH][16];
} Workspace;

static Boolean Measure(DmOpenRef db, Workspace *work, UInt16 sample, Boolean decrypt)
{
    const Record *batch = records + sample * BATCH;
    int error = 0;
    Show(decrypt ? "AES-GCM decrypt" : "AES-GCM encrypt");
    EvtResetAutoOffTimer();
    UInt32 start = TimGetTicks();
    for (UInt16 i = 0; i < BATCH; ++i) {
        const Record *r = &batch[i];
        if (decrypt)
            error |= wc_AesGcmDecrypt(&work->aes, work->output[i], r->ciphertext,
                sizeof(plaintext), r->iv, sizeof(r->iv), r->tag, sizeof(r->tag),
                aad, sizeof(aad));
        else
            error |= wc_AesGcmEncrypt(&work->aes, work->output[i], plaintext,
                sizeof(plaintext), r->iv, sizeof(r->iv), work->tags[i],
                sizeof(r->tag), aad, sizeof(aad));
    }
    UInt32 ticks = TimGetTicks() - start;
    if (error) return false;
    for (UInt16 i = 0; i < BATCH; ++i) {
        const Record *r = &batch[i];
        if (MemCmp(work->output[i], decrypt ? plaintext : r->ciphertext,
                   sizeof(plaintext)) != 0 ||
            (!decrypt && MemCmp(work->tags[i], r->tag, sizeof(r->tag)) != 0))
            return false;
    }
    return Sample(db, decrypt ? "aes_gcm_decrypt" : "aes_gcm_encrypt", sample, ticks);
}

static Boolean Run(DmOpenRef db)
{
    Workspace *work = MemPtrNew(sizeof(Workspace));
    if (!work) return false;
    Boolean ok = false;
    if (wc_AesInit(&work->aes, NULL, INVALID_DEVID) == 0) {
        ok = wc_AesGcmSetKey(&work->aes, key, sizeof(key)) == 0 &&
            Emit(db, "case,sample,ticks,frequency\n");
        for (UInt16 sample = 0; ok && sample < SAMPLES; ++sample) {
            Boolean first = sample & 1;
            ok = Measure(db, work, sample, first) && Measure(db, work, sample, !first);
            const Record *r = &records[sample * BATCH];
            UInt8 bad[16];
            MemMove(bad, r->tag, sizeof(bad));
            bad[sample] ^= 1;
            if (wc_AesGcmDecrypt(&work->aes, work->output[0], r->ciphertext,
                    sizeof(plaintext), r->iv, sizeof(r->iv), bad, sizeof(bad),
                    aad, sizeof(aad)) != AES_GCM_AUTH_E)
                ok = false;
        }
        wc_AesFree(&work->aes);
    }
    MemPtrFree(work);
    return ok;
}
