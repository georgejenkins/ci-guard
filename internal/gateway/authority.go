package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/georgejenkins/ci-guard/internal/policy"
)

// Authority signs the certificates for hosts whose traffic is decrypted. Each
// job has its own, which is only valid for those hosts if the policy lists them.
type Authority struct {
	Certificate string `json:"certificate"` // PEM
	Key         string `json:"key"`         // PEM
}

// validity is longer than any job runs.
const validity = 7 * 24 * time.Hour

// NewAuthority makes an authority for the hosts that a policy limits, now or
// once the network is closed. If the requests to all hosts are read, it is valid
// for any.
func NewAuthority(c *Config) (*Authority, error) {
	var domains []string
	rules := c.Policy.HTTPS
	if c.enforce() {
		rules = slices.Concat(rules, c.Closed().Policy.HTTPS)
	}
	for _, r := range rules {
		if d := strings.TrimPrefix(r.Host, "*."); !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	if !c.enforce() && c.Policy.TLSVisibility == policy.VisibilityAll {
		domains = nil
	} else if len(domains) == 0 {
		return nil, errors.New("the policy limits no hosts")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "ci-guard, for this job only"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(validity),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		PermittedDNSDomains: domains, PermittedDNSDomainsCritical: len(domains) > 0,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &Authority{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Key:         string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}, nil
}

// signer makes a certificate for each host once.
type signer struct {
	authority tls.Certificate
	key       *ecdsa.PrivateKey

	mu    sync.Mutex
	hosts map[string]*tls.Certificate
}

func newSigner(a *Authority) (*signer, error) {
	pair, err := tls.X509KeyPair([]byte(a.Certificate), []byte(a.Key))
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &signer{authority: pair, key: key, hosts: make(map[string]*tls.Certificate)}, nil
}

func (s *signer) certificate(host string) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.hosts[host]; c != nil {
		return c, nil
	}
	template := &x509.Certificate{
		Subject:   pkix.Name{Organization: []string{"ci-guard"}},
		NotBefore: s.authority.Leaf.NotBefore, NotAfter: s.authority.Leaf.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, DNSNames: []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, s.authority.Leaf, &s.key.PublicKey, s.authority.PrivateKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: s.key}
	s.hosts[host] = c
	return c, nil
}
