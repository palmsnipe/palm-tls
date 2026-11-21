#include <PalmOS.h>

#include "palm_tls.h"

void PalmTlsArmletInitialize(DmOpenRef *libraryDbRefP)
{
    (void)libraryDbRefP;
}

void PalmTlsArmletShutdown(void)
{
}

UInt16 PalmTlsArmletGetStatus(void)
{
    return palmTlsArmUnavailable;
}

void PalmTlsArmletDisable(void)
{
}
