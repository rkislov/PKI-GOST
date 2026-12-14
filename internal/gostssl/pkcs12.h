#include <openssl/bio.h>
#include <stddef.h>

enum {
    EDI_PFX_OK = 1,
    EDI_PFX_INVALID,
    EDI_PFX_PASSWORD,
    EDI_PFX_FAILED
};

int edi_gostssl_init(void);
int edi_decode_pfx(const unsigned char *data, long len, const char *password,
                   BIO **out, char *detail, size_t detail_len);
int edi_encode_transport_pfx(const unsigned char *certs, long certs_len,
                             const unsigned char *pkcs8, long pkcs8_len,
                             const char *password, int iterations,
                             BIO **out, char *detail, size_t detail_len);
long edi_pfx_output(BIO *out, char **data);
void edi_clear_pfx_output(BIO *out);
