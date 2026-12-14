//go:build gostssl && cgo

#include "pkcs12.h"
#include <openssl/err.h>
#include <openssl/pkcs12.h>

int edi_encode_transport_pfx(const unsigned char *certs, long certs_len,
                             const unsigned char *pkcs8, long pkcs8_len,
                             const char *password, int iterations,
                             BIO **out, char *detail, size_t detail_len)
{
    const unsigned char *cursor = certs;
    const unsigned char *end = certs + certs_len;
    const unsigned char *key_cursor = pkcs8;
    PKCS8_PRIV_KEY_INFO *info = NULL;
    EVP_PKEY *key = NULL;
    X509 *leaf = NULL, *extra = NULL;
    STACK_OF(X509) *chain = NULL;
    PKCS12 *pfx = NULL;
    BIO *encoded = NULL;
    int success = 0;

    ERR_clear_error();
    info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &key_cursor, pkcs8_len);
    if (info == NULL || key_cursor != pkcs8 + pkcs8_len)
        goto cleanup;
    key = EVP_PKCS82PKEY(info);
    if (key == NULL)
        goto cleanup;
    if (!EVP_PKEY_is_a(key, SN_id_GostR3410_2012_256)
        && !EVP_PKEY_is_a(key, SN_id_GostR3410_2012_512)) {
        OPENSSL_strlcpy(detail, "ТК-26 поддерживает ключи ГОСТ Р 34.10-2012 256 и 512 бит", detail_len);
        goto cleanup;
    }

    leaf = d2i_X509(NULL, &cursor, certs_len);
    if (leaf == NULL || !X509_check_private_key(leaf, key))
        goto cleanup;
    chain = sk_X509_new_null();
    if (chain == NULL)
        goto cleanup;
    while (cursor < end) {
        extra = d2i_X509(NULL, &cursor, (long)(end - cursor));
        if (extra == NULL || !sk_X509_push(chain, extra))
            goto cleanup;
        extra = NULL;
    }

    /* MAC is added by Go so the parameter is absent and legacy modes in the
     * surrounding environment cannot change the RFC 9548 derivation. */
    pfx = PKCS12_create(password, NULL, key, leaf, chain,
                        NID_kuznyechik_ctr_acpkm, NID_kuznyechik_ctr_acpkm,
                        iterations, -1, 0);
    encoded = BIO_new(BIO_s_mem());
    if (pfx == NULL || encoded == NULL || !i2d_PKCS12_bio(encoded, pfx))
        goto cleanup;
    *out = encoded;
    encoded = NULL;
    success = 1;

cleanup:
    if (!success && detail[0] == '\0') {
        unsigned long err = ERR_peek_last_error();
        if (err != 0)
            ERR_error_string_n(err, detail, detail_len);
        else
            OPENSSL_strlcpy(detail, "не удалось обработать ключ или цепочку", detail_len);
    }
    ERR_clear_error();
    BIO_free(encoded);
    PKCS12_free(pfx);
    sk_X509_pop_free(chain, X509_free);
    X509_free(extra);
    X509_free(leaf);
    EVP_PKEY_free(key);
    PKCS8_PRIV_KEY_INFO_free(info);
    return success;
}
