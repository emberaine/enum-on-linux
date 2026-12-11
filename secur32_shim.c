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

       SECURITY_STATUS rc = pReal(pszPrincipal, pszPackage, fCredentialUse, pvLogonId,
                               pAuthData, pGetKeyFn, pvGetKeyArgument, phCredential, ptsExpiry);

        if (rc == (SECURITY_STATUS)0x80090304 && (fCredentialUse & 1) && pAuthData) {
        SCHANNEL_CRED v4 = *(SCHANNEL_CRED*)pAuthData;
        v4.grbitEnabledProtocols = 0;
        rc = pReal(pszPrincipal, pszPackage, 3 /* SECPKG_CRED_BOTH */, pvLogonId,
                   &v4, pGetKeyFn, pvGetKeyArgument, phCredential, ptsExpiry);

        if (rc != 0 && v4.cCreds > 0 && v4.paCred && v4.paCred[0]) {
            HMODULE hC32 = LoadLibraryW(L"C:\\windows\\system32\\crypt32.dll");
            typedef BOOL (WINAPI *PFN_Capk)(PCCERT_CONTEXT, DWORD, void*, ULONG_PTR*, DWORD*, BOOL*);
            PFN_Capk pCapk = hC32 ? (PFN_Capk)GetProcAddress(hC32, "CryptAcquireCertificatePrivateKey") : NULL;
            ULONG_PTR hKey = 0; DWORD spec = 0; BOOL freeKey = FALSE;
            BOOL ok = pCapk ? pCapk(v4.paCred[0], 0x40 /* CRYPT_ACQUIRE_SILENT_FLAG */, NULL, &hKey, &spec, &freeKey) : FALSE;
            DWORD capkErr = GetLastError();
            HANDLE hf = CreateFileA("shim_secur32.log", FILE_APPEND_DATA, FILE_SHARE_READ,
                                    NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                char buf[160];
                int len = wsprintfA(buf, "capk_ok=%d spec=%u capkErr=0x%x (%u)\r\n", ok, spec, capkErr, capkErr);
                DWORD written;
                WriteFile(hf, buf, len, &written, NULL);
                CloseHandle(hf);
            }
        }
    }



    if (rc != 0 || (fCredentialUse & 1)) {
        HANDLE hf = CreateFileA("shim_secur32.log", FILE_APPEND_DATA, FILE_SHARE_READ,
                                NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            char buf[256];
            DWORD ver = pAuthData ? *(DWORD*)pAuthData : 0;
            DWORD cCreds = (pAuthData && ver >= 4) ? ((SCHANNEL_CRED*)pAuthData)->cCreds : 0;
            DWORD flags = (pAuthData && ver >= 4) ? ((SCHANNEL_CRED*)pAuthData)->dwFlags : 0;
            DWORD protos = (pAuthData && ver >= 4) ? ((SCHANNEL_CRED*)pAuthData)->grbitEnabledProtocols : 0;
            int len = wsprintfA(buf, "use=0x%x ver=%u cCreds=%u flags=0x%x protos=0x%x rc=0x%x (%d)\r\n",
                                fCredentialUse, ver, cCreds, flags, protos, (unsigned)rc, (int)rc);
            DWORD written;
            WriteFile(hf, buf, len, &written, NULL);
            CloseHandle(hf);
        }
    }
    return rc;

}
