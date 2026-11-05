package traffic

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// ensureLeafParsed fills cert.Leaf, which goproxy needs to sign MITM leaf certs.
// tls.X509KeyPair leaves Leaf nil; parse it from the first certificate.
func ensureLeafParsed(cert *tls.Certificate) error {
	if cert.Leaf != nil {
		return nil
	}
	if len(cert.Certificate) == 0 {
		return fmt.Errorf("CA has no certificate bytes")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse CA leaf: %w", err)
	}
	cert.Leaf = leaf
	return nil
}

// generateMITMCA mints a self-signed CA for MITM signing. Used only on a fresh
// install where no CA exists yet; an existing go-mitmproxy CA is reused as-is so
// trust survives the library swap.
func generateMITMCA() (cert *tls.Certificate, certPEM, keyPEM []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "forge recording proxy CA", Organization: []string{"forge"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := ensureLeafParsed(&tlsCert); err != nil {
		return nil, nil, nil, err
	}
	return &tlsCert, certPEM, keyPEM, nil
}

// dialViaSOCKS5 opens a TCP connection to addr through a socks5 egress proxy,
// honoring optional user:pass in the proxy URL.
func dialViaSOCKS5(ctx context.Context, proxyURL *url.URL, addr string) (net.Conn, error) {
	var auth *xproxy.Auth
	if u := proxyURL.User; u != nil {
		pw, _ := u.Password()
		auth = &xproxy.Auth{User: u.Username(), Password: pw}
	}
	d, err := xproxy.SOCKS5("tcp", proxyURL.Host, auth, xproxy.Direct)
	if err != nil {
		return nil, err
	}
	if cd, ok := d.(xproxy.ContextDialer); ok {
		return cd.DialContext(ctx, "tcp", addr)
	}
	return d.Dial("tcp", addr)
}
