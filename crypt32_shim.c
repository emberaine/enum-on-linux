#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>

#ifndef CERT_CREATE_SELFSIGN_NO_KEY_INFO
#define CERT_CREATE_SELFSIGN_NO_KEY_INFO 0x00000001
#endif

typedef PCCERT_CONTEXT (WINAPI *PFN_CertCreateSelfSignCertificate)(
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hCryptProvOrNCryptKey,
    PCERT_NAME_BLOB pSubjectIssuerBlob,
    DWORD dwFlags,
    PCRYPT_KEY_PROV_INFO pKeyProvInfo,
    PCRYPT_ALGORITHM_IDENTIFIER pSignatureAlgorithm,
    PSYSTEMTIME pStartTime,
    PSYSTEMTIME pEndTime,
    PCERT_EXTENSIONS pExtensions
);

PCCERT_CONTEXT WINAPI Shim_CertCreateSelfSignCertificate(
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hCryptProvOrNCryptKey,
    PCERT_NAME_BLOB pSubjectIssuerBlob,
    DWORD dwFlags,
    PCRYPT_KEY_PROV_INFO pKeyProvInfo,
    PCRYPT_ALGORITHM_IDENTIFIER pSignatureAlgorithm,
    PSYSTEMTIME pStartTime,
    PSYSTEMTIME pEndTime,
    PCERT_EXTENSIONS pExtensions)
{
    HMODULE hReal = LoadLibraryW(L"C:\\windows\\system32\\crypt32.dll");
    if (!hReal) return NULL;

    PFN_CertCreateSelfSignCertificate pReal =
        (PFN_CertCreateSelfSignCertificate)GetProcAddress(hReal, "CertCreateSelfSignCertificate");
    if (!pReal) return NULL;

    PCCERT_CONTEXT ctx = pReal(hCryptProvOrNCryptKey, pSubjectIssuerBlob, dwFlags,
                               pKeyProvInfo, pSignatureAlgorithm, pStartTime, pEndTime, pExtensions);
    if (ctx) return ctx;

    HCRYPTPROV hProv = 0;
    HCRYPTKEY hKey = 0;
    WCHAR container[] = L"EnumWineShimContainer";

    CryptAcquireContextW(&hProv, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&hProv, container, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) {
        return NULL;
    }
    if (!CryptGenKey(hProv, AT_SIGNATURE, (2048 << 16) | CRYPT_EXPORTABLE, &hKey)) {
        CryptReleaseContext(hProv, 0);
        return NULL;
    }
    CryptDestroyKey(hKey);
    if (!CryptGenKey(hProv, AT_KEYEXCHANGE, (2048 << 16) | CRYPT_EXPORTABLE, &hKey)) {
        CryptReleaseContext(hProv, 0);
        return NULL;
    }
    CryptDestroyKey(hKey);

    ctx = pReal(hProv, pSubjectIssuerBlob, 0, NULL,
            pSignatureAlgorithm, pStartTime, pEndTime, pExtensions);
    if (!ctx) {
        DWORD err = GetLastError();
        CryptReleaseContext(hProv, 0);
        SetLastError(err ? err : 1004);
        return NULL;
    }

    typedef BOOL (WINAPI *PFN_CertSetCertificateContextProperty)(PCCERT_CONTEXT, DWORD, DWORD, const void*);
    PFN_CertSetCertificateContextProperty pSetProp =
        (PFN_CertSetCertificateContextProperty)GetProcAddress(hReal, "CertSetCertificateContextProperty");
    if (pSetProp) {
        CRYPT_KEY_PROV_INFO kpi;
        ZeroMemory(&kpi, sizeof(kpi));
        kpi.pwszContainerName = container;
        kpi.pwszProvName = NULL;
        kpi.dwProvType = PROV_RSA_AES;
        kpi.dwKeySpec = AT_KEYEXCHANGE;
        pSetProp(ctx, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi);
    }

    typedef HCERTSTORE (WINAPI *PFN_CertOpenStore)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void*);
    typedef BOOL (WINAPI *PFN_CertAddCertificateContextToStore)(HCERTSTORE, PCCERT_CONTEXT, DWORD, PCCERT_CONTEXT*);
    typedef BOOL (WINAPI *PFN_PFXExportCertStoreEx)(HCERTSTORE, CRYPT_DATA_BLOB*, LPCWSTR, void*, DWORD);
    typedef HCERTSTORE (WINAPI *PFN_PFXImportCertStore)(CRYPT_DATA_BLOB*, LPCWSTR, DWORD);
    typedef PCCERT_CONTEXT (WINAPI *PFN_CertEnumCertificatesInStore)(HCERTSTORE, PCCERT_CONTEXT);
    typedef BOOL (WINAPI *PFN_CertCloseStore)(HCERTSTORE, DWORD);

    PFN_CertOpenStore pOpenStore = (PFN_CertOpenStore)GetProcAddress(hReal, "CertOpenStore");
    PFN_CertAddCertificateContextToStore pAddCert = (PFN_CertAddCertificateContextToStore)GetProcAddress(hReal, "CertAddCertificateContextToStore");
    PFN_PFXExportCertStoreEx pPfxExport = (PFN_PFXExportCertStoreEx)GetProcAddress(hReal, "PFXExportCertStoreEx");
    PFN_PFXImportCertStore pPfxImport = (PFN_PFXImportCertStore)GetProcAddress(hReal, "PFXImportCertStore");
    PFN_CertEnumCertificatesInStore pEnumCert = (PFN_CertEnumCertificatesInStore)GetProcAddress(hReal, "CertEnumCertificatesInStore");
    PFN_CertCloseStore pCloseStore = (PFN_CertCloseStore)GetProcAddress(hReal, "CertCloseStore");

    if (pOpenStore && pAddCert && pPfxExport && pPfxImport && pEnumCert && pCloseStore) {
        HCERTSTORE hMem = pOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (hMem) {
            pAddCert(hMem, ctx, CERT_STORE_ADD_ALWAYS, NULL);
            CRYPT_DATA_BLOB pfx = {0, NULL};
            if (pPfxExport(hMem, &pfx, L"enum", NULL, EXPORT_PRIVATE_KEYS) && pfx.cbData > 0) {
                pfx.pbData = (BYTE*)HeapAlloc(GetProcessHeap(), 0, pfx.cbData);
                if (pPfxExport(hMem, &pfx, L"enum", NULL, EXPORT_PRIVATE_KEYS)) {
                    HCERTSTORE hPfxStore = pPfxImport(&pfx, L"enum", CRYPT_EXPORTABLE);
                    if (hPfxStore) {
                        PCCERT_CONTEXT pfxCtx = pEnumCert(hPfxStore, NULL);
                        if (pfxCtx) {
                            pCloseStore(hMem, 0);
                            HeapFree(GetProcessHeap(), 0, pfx.pbData);
                            CryptReleaseContext(hProv, 0);
                            return pfxCtx;
                        }
                        pCloseStore(hPfxStore, 0);
                    }
                }
                HeapFree(GetProcessHeap(), 0, pfx.pbData);
            }
            pCloseStore(hMem, 0);
        }
    }

    CryptReleaseContext(hProv, 0);
    return ctx;
}

