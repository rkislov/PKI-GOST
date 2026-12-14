package gostssl

// Identity contains the certificate, its PKCS#8 private key and additional
// certificates from a password-protected PKCS#12 container.
type Identity struct {
	Certificates [][]byte
	PrivateKey   []byte
}
