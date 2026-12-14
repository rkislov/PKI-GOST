//go:build gostssl && cgo

#include "pkcs12.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>

extern OSSL_provider_init_fn GOST_provider_init;

int edi_gostssl_init(void)
{
    /* Keep these built-in providers loaded for the lifetime of the process. */
    return OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)
        && OSSL_PROVIDER_add_builtin(NULL, "gostprov", GOST_provider_init)
        && OSSL_PROVIDER_load(NULL, "default") != NULL
        && OSSL_PROVIDER_load(NULL, "legacy") != NULL
        && OSSL_PROVIDER_load(NULL, "gostprov") != NULL;
}

long edi_pfx_output(BIO *out, char **data)
{
    return BIO_get_mem_data(out, data);
}

void edi_clear_pfx_output(BIO *out)
{
    char *data = NULL;
    if (out != NULL) {
        long len = edi_pfx_output(out, &data);
        if (len > 0)
            OPENSSL_cleanse(data, (size_t)len);
        BIO_free(out);
    }
}

int edi_decode_pfx(const unsigned char *data, long len, const char *password,
                   BIO **out, char *detail, size_t detail_len)
{
    const unsigned char *cursor = data;
    PKCS12 *pfx = NULL;
    X509 *cert = NULL;
    EVP_PKEY *key = NULL;
    STACK_OF(X509) *chain = NULL;
    BIO *pem = NULL;
    int result = EDI_PFX_FAILED;

    ERR_clear_error();
    pfx = d2i_PKCS12(NULL, &cursor, len);
    if (pfx == NULL || cursor != data + len || !PKCS12_mac_present(pfx)) {
        result = EDI_PFX_INVALID;
        goto cleanup;
    }
    if (!PKCS12_parse(pfx, password, &key, &cert, &chain)) {
        unsigned long err = ERR_peek_last_error();
        if (ERR_GET_LIB(err) == ERR_LIB_PKCS12
            && ERR_GET_REASON(err) == PKCS12_R_MAC_VERIFY_FAILURE)
            result = EDI_PFX_PASSWORD;
        goto cleanup;
    }
    /* A certificate-only archive is unambiguous when it has one certificate. */
    if (cert == NULL && key == NULL && sk_X509_num(chain) == 1)
        cert = sk_X509_shift(chain);
    if (cert == NULL || sk_X509_num(chain) > 15) {
        OPENSSL_strlcpy(detail, "нет однозначного основного сертификата или цепочка слишком длинная", detail_len);
        goto cleanup;
    }

    pem = BIO_new(BIO_s_secmem());
    if (pem == NULL || !PEM_write_bio_X509(pem, cert))
        goto cleanup;
    for (int i = 0; i < sk_X509_num(chain); i++) {
        if (!PEM_write_bio_X509(pem, sk_X509_value(chain, i)))
            goto cleanup;
    }
    if (key != NULL && !PEM_write_bio_PKCS8PrivateKey(pem, key, NULL, NULL, 0, NULL, NULL))
        goto cleanup;
    *out = pem;
    pem = NULL;
    result = EDI_PFX_OK;

cleanup:
    if (result == EDI_PFX_FAILED && detail[0] == '\0') {
        unsigned long err = ERR_peek_last_error();
        if (err != 0)
            ERR_error_string_n(err, detail, detail_len);
        else
            OPENSSL_strlcpy(detail, "не удалось прочитать сертификат или ключ", detail_len);
    }
    ERR_clear_error();
    edi_clear_pfx_output(pem);
    sk_X509_pop_free(chain, X509_free);
    EVP_PKEY_free(key);
    X509_free(cert);
    PKCS12_free(pfx);
    return result;
}
