#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <openssl/bio.h>

#define SHIM_MAGIC ((ULONG_PTR)0x5348494DULL)

static void shim_log(const char *msg, int a, int b) {
    HANDLE hf = CreateFileA("shim_proxy_traffic.log", FILE_APPEND_DATA, FILE_SHARE_READ,
                            NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        char buf[128];
        int len = wsprintfA(buf, "%s a=%d b=%d\r\n", msg, a, b);
        DWORD w;
        WriteFile(hf, buf, len, &w, NULL);
        CloseHandle(hf);
    }
}

typedef struct _SHIM_CTX {
    SSL *ssl;
    BIO *net_bio;
} SHIM_CTX;

static HMODULE get_real_secur32(void) {
    static HMODULE h = NULL;
    if (!h) h = LoadLibraryW(L"C:\\windows\\system32\\secur32.dll");
    return h;
}

static PSecBuffer find_buf(PSecBufferDesc desc, ULONG type) {
    if (!desc) return NULL;
    for (ULONG i = 0; i < desc->cBuffers; i++) {
        if ((desc->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == type) {
            return &desc->pBuffers[i];
        }
    }
    return NULL;
}

static SSL_CTX *create_ephemeral_server_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;

    /* Clamp to TLS 1.2 so record sizes match Schannel StreamSizes */
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);

    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    if (!pkey) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    X509 *x509 = X509_new();
    if (!x509) {
        EVP_PKEY_free(pkey);
        SSL_CTX_free(ctx);
        return NULL;
    }

    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509), 31536000L);
    X509_set_pubkey(x509, pkey);

    X509_NAME *name = (X509_NAME *)X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char *)"localhost", -1, -1, 0);
    X509_set_issuer_name(x509, name);
    X509_sign(x509, pkey, EVP_sha256());

    SSL_CTX_use_certificate(ctx, x509);
    SSL_CTX_use_PrivateKey(ctx, pkey);

    X509_free(x509);
    EVP_PKEY_free(pkey);
    return ctx;
}

typedef SECURITY_STATUS (SEC_ENTRY *PFN_AcquireCredentialsHandleW)(
    LPWSTR, LPWSTR, ULONG, void*, void*, SEC_GET_KEY_FN, void*, PCredHandle, PTimeStamp);

SECURITY_STATUS SEC_ENTRY Shim_AcquireCredentialsHandleW(
    LPWSTR pszPrincipal, LPWSTR pszPackage, ULONG fCredentialUse,
    void *pvLogonId, void *pAuthData, SEC_GET_KEY_FN pGetKeyFn,
    void *pvGetKeyArgument, PCredHandle phCredential, PTimeStamp ptsExpiry)
{
    if ((fCredentialUse & SECPKG_CRED_INBOUND) && phCredential) {
        SSL_CTX *ctx = create_ephemeral_server_ctx();
        if (!ctx) return SEC_E_INTERNAL_ERROR;
        phCredential->dwLower = (ULONG_PTR)ctx;
        phCredential->dwUpper = SHIM_MAGIC;
        if (ptsExpiry) {
            ptsExpiry->LowPart = 0xFFFFFFFF;
            ptsExpiry->HighPart = 0x7FFFFFFF;
        }
        return SEC_E_OK;
    }

    HMODULE hReal = get_real_secur32();
    PFN_AcquireCredentialsHandleW pReal = hReal ?
        (PFN_AcquireCredentialsHandleW)GetProcAddress(hReal, "AcquireCredentialsHandleW") : NULL;
    if (!pReal) return SEC_E_INTERNAL_ERROR;

    return pReal(pszPrincipal, pszPackage, fCredentialUse, pvLogonId,
                 pAuthData, pGetKeyFn, pvGetKeyArgument, phCredential, ptsExpiry);
}

typedef SECURITY_STATUS (SEC_ENTRY *PFN_AcceptSecurityContext)(
    PCredHandle, PCtxtHandle, PSecBufferDesc, ULONG, ULONG,
    PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp);

SECURITY_STATUS SEC_ENTRY Shim_AcceptSecurityContext(
    PCredHandle phCredential, PCtxtHandle phContext, PSecBufferDesc pInput,
    ULONG fContextReq, ULONG TargetDataRep, PCtxtHandle phNewContext,
    PSecBufferDesc pOutput, PULONG pfContextAttr, PTimeStamp ptsExpiry)
{
    if ((phCredential && phCredential->dwUpper == SHIM_MAGIC) ||
        (phContext && phContext->dwUpper == SHIM_MAGIC)) {

        SHIM_CTX *sctx = NULL;
        if (phContext && phContext->dwUpper == SHIM_MAGIC) {
            sctx = (SHIM_CTX *)phContext->dwLower;
        } else {
            SSL_CTX *ctx = (SSL_CTX *)phCredential->dwLower;
            sctx = (SHIM_CTX *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SHIM_CTX));
            if (!sctx) return SEC_E_INSUFFICIENT_MEMORY;
            sctx->ssl = SSL_new(ctx);
            BIO *app_bio = NULL;
            BIO_new_bio_pair(&app_bio, 65536, &sctx->net_bio, 65536);
            SSL_set_bio(sctx->ssl, app_bio, app_bio);
            SSL_set_accept_state(sctx->ssl);
        }

        if (phNewContext) {
            phNewContext->dwLower = (ULONG_PTR)sctx;
            phNewContext->dwUpper = SHIM_MAGIC;
        }

        PSecBuffer inTok = find_buf(pInput, SECBUFFER_TOKEN);
        if (inTok && inTok->pvBuffer && inTok->cbBuffer > 0) {
            BIO_write(sctx->net_bio, inTok->pvBuffer, (int)inTok->cbBuffer);
        }

        int hs = SSL_do_handshake(sctx->ssl);
        int sslErr = (hs <= 0) ? SSL_get_error(sctx->ssl, hs) : SSL_ERROR_NONE;

        PSecBuffer outTok = find_buf(pOutput, SECBUFFER_TOKEN);
        if (outTok) {
            size_t pending = BIO_ctrl_pending(sctx->net_bio);
            if (pending > 0) {
                if (fContextReq & ISC_REQ_ALLOCATE_MEMORY) {
                    outTok->pvBuffer = HeapAlloc(GetProcessHeap(), 0, pending);
                    outTok->cbBuffer = (ULONG)pending;
                }
                if (outTok->pvBuffer && outTok->cbBuffer >= pending) {
                    int n = BIO_read(sctx->net_bio, outTok->pvBuffer, (int)pending);
                    outTok->cbBuffer = (n > 0) ? (ULONG)n : 0;
                }
            } else {
                outTok->cbBuffer = 0;
            }
        }

        PSecBuffer extraBuf = find_buf(pInput, SECBUFFER_EMPTY);
        size_t leftover = BIO_ctrl_pending(sctx->net_bio);
        if ((hs == 1 || SSL_is_init_finished(sctx->ssl)) && leftover > 0 && extraBuf) {
            extraBuf->BufferType = SECBUFFER_EXTRA;
            extraBuf->cbBuffer = (ULONG)leftover;
            BIO_reset(sctx->net_bio);
        }

        if (pfContextAttr) *pfContextAttr = fContextReq;
        if (ptsExpiry) {
            ptsExpiry->LowPart = 0xFFFFFFFF;
            ptsExpiry->HighPart = 0x7FFFFFFF;
        }

        shim_log("accept", hs, sslErr);
        if (hs == 1 || SSL_is_init_finished(sctx->ssl)) return SEC_E_OK;
        if (sslErr == SSL_ERROR_WANT_READ || sslErr == SSL_ERROR_WANT_WRITE) {
            return SEC_I_CONTINUE_NEEDED;
        }
        return SEC_E_INTERNAL_ERROR;
    }

    HMODULE hReal = get_real_secur32();
    PFN_AcceptSecurityContext pReal = hReal ?
        (PFN_AcceptSecurityContext)GetProcAddress(hReal, "AcceptSecurityContext") : NULL;
    return pReal ? pReal(phCredential, phContext, pInput, fContextReq, TargetDataRep,
                         phNewContext, pOutput, pfContextAttr, ptsExpiry) : SEC_E_INTERNAL_ERROR;
}

typedef SECURITY_STATUS (SEC_ENTRY *PFN_DecryptMessage)(PCtxtHandle, PSecBufferDesc, ULONG, PULONG);

SECURITY_STATUS SEC_ENTRY Shim_DecryptMessage(
    PCtxtHandle phContext, PSecBufferDesc pMessage, ULONG MessageSeqNo, PULONG pfQOP)
{
    if (phContext && phContext->dwUpper == SHIM_MAGIC) {
        SHIM_CTX *sctx = (SHIM_CTX *)phContext->dwLower;
        PSecBuffer dataBuf = find_buf(pMessage, SECBUFFER_DATA);
        if (!dataBuf || !dataBuf->pvBuffer || dataBuf->cbBuffer == 0) return SEC_E_INCOMPLETE_MESSAGE;

        BYTE *origPtr = (BYTE *)dataBuf->pvBuffer;
        ULONG origLen = dataBuf->cbBuffer;

        BIO_write(sctx->net_bio, origPtr, (int)origLen);

        BYTE *tmp = (BYTE *)HeapAlloc(GetProcessHeap(), 0, origLen + 4096);
        if (!tmp) return SEC_E_INSUFFICIENT_MEMORY;

        int total = 0;
        for (;;) {
            int n = SSL_read(sctx->ssl, tmp + total, (int)(origLen + 4096 - total));
            if (n > 0) total += n;
            else break;
        }

        size_t leftover = BIO_ctrl_pending(sctx->net_bio);
        shim_log("decrypt", total, (int)leftover);
        if (total <= 0) {
            int err = SSL_get_error(sctx->ssl, total);
            HeapFree(GetProcessHeap(), 0, tmp);
            if (leftover > 0) BIO_reset(sctx->net_bio);
            if (err == SSL_ERROR_ZERO_RETURN) return SEC_I_CONTEXT_EXPIRED;
            return SEC_E_INCOMPLETE_MESSAGE;
        }

        if ((ULONG)total > origLen) total = (int)origLen;
        CopyMemory(origPtr, tmp, total);
        dataBuf->cbBuffer = (ULONG)total;
        HeapFree(GetProcessHeap(), 0, tmp);

        PSecBuffer extraSlot = NULL;
        for (ULONG i = 0; i < pMessage->cBuffers; i++) {
            ULONG t = pMessage->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK;
            if (t == SECBUFFER_STREAM_HEADER || t == SECBUFFER_STREAM_TRAILER) {
                pMessage->pBuffers[i].cbBuffer = 0;
                pMessage->pBuffers[i].BufferType = SECBUFFER_EMPTY;
            }
            if ((pMessage->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == SECBUFFER_EMPTY && !extraSlot) {
                extraSlot = &pMessage->pBuffers[i];
            }
        }

        if (leftover > 0 && leftover <= origLen && extraSlot) {
            extraSlot->BufferType = SECBUFFER_EXTRA;
            extraSlot->pvBuffer = origPtr + (origLen - (ULONG)leftover);
            extraSlot->cbBuffer = (ULONG)leftover;
            BIO_reset(sctx->net_bio);
        }

        if (pfQOP) *pfQOP = 0;
        return SEC_E_OK;
    }

    HMODULE hReal = get_real_secur32();
    PFN_DecryptMessage pReal = hReal ?
        (PFN_DecryptMessage)GetProcAddress(hReal, "DecryptMessage") : NULL;
    return pReal ? pReal(phContext, pMessage, MessageSeqNo, pfQOP) : SEC_E_INTERNAL_ERROR;
}

typedef SECURITY_STATUS (SEC_ENTRY *PFN_EncryptMessage)(PCtxtHandle, ULONG, PSecBufferDesc, ULONG);

SECURITY_STATUS SEC_ENTRY Shim_EncryptMessage(
    PCtxtHandle phContext, ULONG fQOP, PSecBufferDesc pMessage, ULONG MessageSeqNo)
{
    if (phContext && phContext->dwUpper == SHIM_MAGIC) {
        SHIM_CTX *sctx = (SHIM_CTX *)phContext->dwLower;
        PSecBuffer hdrBuf = find_buf(pMessage, SECBUFFER_STREAM_HEADER);
        PSecBuffer dataBuf = find_buf(pMessage, SECBUFFER_DATA);
        PSecBuffer trlBuf = find_buf(pMessage, SECBUFFER_STREAM_TRAILER);
        if (!dataBuf) return SEC_E_INVALID_TOKEN;

        if (dataBuf->pvBuffer && dataBuf->cbBuffer > 0) {
            SSL_write(sctx->ssl, dataBuf->pvBuffer, (int)dataBuf->cbBuffer);
        }

        size_t pending = BIO_ctrl_pending(sctx->net_bio);
        if (pending == 0) return SEC_E_INTERNAL_ERROR;

        BYTE *enc = (BYTE *)HeapAlloc(GetProcessHeap(), 0, pending);
        if (!enc) return SEC_E_INSUFFICIENT_MEMORY;
        int n = BIO_read(sctx->net_bio, enc, (int)pending);
        shim_log("encrypt", (int)dataBuf->cbBuffer, n);

        int pos = 0;
        if (hdrBuf && hdrBuf->pvBuffer && hdrBuf->cbBuffer > 0) {
            int copy = (n - pos < (int)hdrBuf->cbBuffer) ? (n - pos) : (int)hdrBuf->cbBuffer;
            CopyMemory(hdrBuf->pvBuffer, enc + pos, copy);
            hdrBuf->cbBuffer = (ULONG)copy;
            pos += copy;
        }
        if (dataBuf->pvBuffer && dataBuf->cbBuffer > 0 && pos < n) {
            int copy = (n - pos < (int)dataBuf->cbBuffer) ? (n - pos) : (int)dataBuf->cbBuffer;
            CopyMemory(dataBuf->pvBuffer, enc + pos, copy);
            dataBuf->cbBuffer = (ULONG)copy;
            pos += copy;
        } else {
            dataBuf->cbBuffer = 0;
        }
        if (trlBuf && trlBuf->pvBuffer && trlBuf->cbBuffer > 0 && pos < n) {
            int copy = (n - pos < (int)trlBuf->cbBuffer) ? (n - pos) : (int)trlBuf->cbBuffer;
            CopyMemory(trlBuf->pvBuffer, enc + pos, copy);
            trlBuf->cbBuffer = (ULONG)copy;
            pos += copy;
        } else if (trlBuf) {
            trlBuf->cbBuffer = 0;
        }

        HeapFree(GetProcessHeap(), 0, enc);
        return SEC_E_OK;
    }

    HMODULE hReal = get_real_secur32();
    PFN_EncryptMessage pReal = hReal ?
        (PFN_EncryptMessage)GetProcAddress(hReal, "EncryptMessage") : NULL;
    return pReal ? pReal(phContext, fQOP, pMessage, MessageSeqNo) : SEC_E_INTERNAL_ERROR;
}

typedef SECURITY_STATUS (SEC_ENTRY *PFN_DeleteSecurityContext)(PCtxtHandle);

SECURITY_STATUS SEC_ENTRY Shim_DeleteSecurityContext(PCtxtHandle phContext) {
    if (phContext && phContext->dwUpper == SHIM_MAGIC) {
        SHIM_CTX *sctx = (SHIM_CTX *)phContext->dwLower;
        if (sctx) {
            if (sctx->ssl) SSL_free(sctx->ssl);
            if (sctx->net_bio) BIO_free(sctx->net_bio);
            HeapFree(GetProcessHeap(), 0, sctx);
        }
        phContext->dwLower = 0;
        phContext->dwUpper = 0;
        return SEC_E_OK;
    }

    HMODULE hReal = get_real_secur32();
    PFN_DeleteSecurityContext pReal = hReal ?
        (PFN_DeleteSecurityContext)GetProcAddress(hReal, "DeleteSecurityContext") : NULL;
    return pReal ? pReal(phContext) : SEC_E_INTERNAL_ERROR;
}

typedef SECURITY_STATUS (SEC_ENTRY *PFN_QueryContextAttributesW)(PCtxtHandle, ULONG, void*);

SECURITY_STATUS SEC_ENTRY Shim_QueryContextAttributesW(
    PCtxtHandle phContext, ULONG ulAttribute, void *pBuffer)
{
    if (phContext && phContext->dwUpper == SHIM_MAGIC && ulAttribute == SECPKG_ATTR_STREAM_SIZES && pBuffer) {
        SecPkgContext_StreamSizes *sz = (SecPkgContext_StreamSizes *)pBuffer;
        sz->cbHeader = 64;
        sz->cbTrailer = 64;
        sz->cbMaximumMessage = 16384;
        sz->cBuffers = 4;
        sz->cbBlockSize = 16;
        return SEC_E_OK;
    }

    HMODULE hReal = get_real_secur32();
    PFN_QueryContextAttributesW pReal = hReal ?
        (PFN_QueryContextAttributesW)GetProcAddress(hReal, "QueryContextAttributesW") : NULL;
    return pReal ? pReal(phContext, ulAttribute, pBuffer) : SEC_E_INTERNAL_ERROR;
}
