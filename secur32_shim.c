#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>

typedef struct _SHIM_SCH_CREDENTIALS {
    DWORD dwVersion;
    DWORD dwCredFormat;
    DWORD cCreds;
    PCCERT_CONTEXT *paCred;
    HCERTSTORE hRootStore;
    DWORD cMappers;
    void **aphMappers;
    DWORD dwSessionLifespan;
    DWORD dwFlags;
    DWORD cTlsParameters;
    void *pTlsParameters;
} SHIM_SCH_CREDENTIALS;

typedef SECURITY_STATUS (SEC_ENTRY *PFN_AcquireCredentialsHandleW)(
    LPWSTR, LPWSTR, ULONG, void*, void*, SEC_GET_KEY_FN, void*, PCredHandle, PTimeStamp);

SECURITY_STATUS SEC_ENTRY Shim_AcquireCredentialsHandleW(
    LPWSTR pszPrincipal,
    LPWSTR pszPackage,
    ULONG fCredentialUse,
    void *pvLogonId,
    void *pAuthData,
    SEC_GET_KEY_FN pGetKeyFn,
    void *pvGetKeyArgument,
    PCredHandle phCredential,
    PTimeStamp ptsExpiry)
{
    HMODULE hReal = LoadLibraryW(L"C:\\windows\\system32\\secur32.dll");
    if (!hReal) return SEC_E_INTERNAL_ERROR;

    PFN_AcquireCredentialsHandleW pReal =
        (PFN_AcquireCredentialsHandleW)GetProcAddress(hReal, "AcquireCredentialsHandleW");
    if (!pReal) return SEC_E_INTERNAL_ERROR;

    if (pAuthData && *(DWORD*)pAuthData == 5) {
        SHIM_SCH_CREDENTIALS *v5 = (SHIM_SCH_CREDENTIALS*)pAuthData;
        SCHANNEL_CRED v4;
        ZeroMemory(&v4, sizeof(v4));
        v4.dwVersion = SCHANNEL_CRED_VERSION; /* 4 */
        v4.cCreds = v5->cCreds;
        v4.paCred = v5->paCred;
        v4.hRootStore = v5->hRootStore;
        v4.dwSessionLifespan = v5->dwSessionLifespan;
        v4.dwFlags = v5->dwFlags;
        return pReal(pszPrincipal, pszPackage, fCredentialUse, pvLogonId,
                     &v4, pGetKeyFn, pvGetKeyArgument, phCredential, ptsExpiry);
    }

    return pReal(pszPrincipal, pszPackage, fCredentialUse, pvLogonId,
                 pAuthData, pGetKeyFn, pvGetKeyArgument, phCredential, ptsExpiry);
}
