package pki

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func parse(t *testing.T, s string) *x509.Certificate {
	t.Helper()
	p, _ := pem.Decode([]byte(s))
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIssueAndRevoke(t *testing.T) {
	if _, err := exec.LookPath("openvpn"); err != nil {
		t.Skip("openvpn is not installed")
	}
	dir, pub := t.TempDir(), t.TempDir()
	ca, err := Open(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	a, err := ca.Issue("taro", 30)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ca.Issue("taro", 30)
	if err != nil {
		t.Fatal(err)
	}
	if a.VPNKey == b.VPNKey || a.TLSCryptV2 == b.TLSCryptV2 || a.WebKey == a.VPNKey {
		t.Fatal("keys are shared")
	}
	roots := x509.NewCertPool()
	roots.AddCert(parse(t, a.CA))
	client := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if _, err := parse(t, a.VPNCert).Verify(client); err != nil {
		t.Fatal(err)
	}
	if _, err := parse(t, a.WebCert).Verify(client); err == nil {
		t.Fatal("a login certificate must not be accepted by the VPN CA")
	}
	for _, bad := range []string{"server", "../x", "A b", "", strings.Repeat("a", 42)} {
		if _, err := ca.Issue(bad, 30); err == nil {
			t.Errorf("issued %q", bad)
		}
	}
	if err := ca.Revoke([]string{a.VPNSerial}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(pub, "crl.pem"))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(raw)
	crl, err := x509.ParseRevocationList(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Text(16) != a.VPNSerial {
		t.Fatal("serial is not on the CRL")
	}
	if ca.Revoke([]string{"deadbeef"}) == nil {
		t.Fatal("revoked an unknown serial")
	}
}
