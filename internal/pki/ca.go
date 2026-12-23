// Package pki holds the certificate authorities. Only the signer process
// (a separate user with no network) ever reads the CA private keys.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

const ServerName = "server"

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,40}$`)

// ValidName reports whether s may be used as a certificate common name.
func ValidName(s string) bool { return nameRE.MatchString(s) && s != ServerName }

// Bundle is everything one device needs. Private keys are returned once and
// never written to disk by the signer.
type Bundle struct {
	CA         string    `json:"ca"`
	VPNCert    string    `json:"vpn_cert"`
	VPNKey     string    `json:"vpn_key"`
	TLSCryptV2 string    `json:"tls_crypt_v2"`
	VPNSerial  string    `json:"vpn_serial"`
	WebCert    string    `json:"web_cert"`
	WebKey     string    `json:"web_key"`
	WebSerial  string    `json:"web_serial"`
	NotAfter   time.Time `json:"not_after"`
}

type issued struct {
	Name     string    `json:"name"`
	NotAfter time.Time `json:"not_after"`
	Revoked  time.Time `json:"revoked,omitzero"`
}

type CA struct {
	Dir    string // private: CA keys
	Public string // world readable: CA certificates and CRL

	mu       sync.Mutex
	vpn, web authority
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func keyPEM(k *ecdsa.PrivateKey) []byte {
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil { // ignore umask
		return err
	}
	return os.Rename(tmp, path)
}

func createAuthority(cn, keyPath, crtPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	t := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return err
	}
	if err := writeFile(keyPath, keyPEM(key), 0o600); err != nil {
		return err
	}
	return writeFile(crtPath, certPEM(der), 0o644)
}

func loadAuthority(keyPath, crtPath string) (authority, error) {
	var a authority
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return a, err
	}
	cb, err := os.ReadFile(crtPath)
	if err != nil {
		return a, err
	}
	k, _ := pem.Decode(kb)
	c, _ := pem.Decode(cb)
	if k == nil || c == nil {
		return a, errors.New("invalid PEM in CA files")
	}
	key, err := x509.ParsePKCS8PrivateKey(k.Bytes)
	if err != nil {
		return a, err
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return a, errors.New("CA key is not ECDSA")
	}
	a.key = ec
	a.cert, err = x509.ParseCertificate(c.Bytes)
	return a, err
}

// Open loads the CAs, creating them on first use.
func Open(dir, public string) (*CA, error) {
	c := &CA{Dir: dir, Public: public}
	load := func(name, cn string) (authority, error) {
		kp, cp := filepath.Join(dir, name+".key"), filepath.Join(public, name+".crt")
		if _, err := os.Stat(kp); errors.Is(err, os.ErrNotExist) {
			if err := createAuthority(cn, kp, cp); err != nil {
				return authority{}, err
			}
		}
		return loadAuthority(kp, cp)
	}
	var err error
	if c.vpn, err = load("ca", "vpnportal VPN CA"); err != nil {
		return nil, err
	}
	if c.web, err = load("web-ca", "vpnportal login CA"); err != nil {
		return nil, err
	}
	tc := filepath.Join(dir, "tls-crypt-v2.key")
	if _, err := os.Stat(tc); errors.Is(err, os.ErrNotExist) {
		if out, err := exec.Command("openvpn", "--genkey", "tls-crypt-v2-server", tc).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("openvpn --genkey: %v: %s", err, out)
		}
	}
	list, err := c.load()
	if err != nil {
		return nil, err
	}
	return c, c.writeCRL(list)
}

func leaf(a authority, cn string, eku x509.ExtKeyUsage, notAfter time.Time) (crt, key []byte, sn string, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	t := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{eku},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, a.cert, &k.PublicKey, a.key)
	if err != nil {
		return nil, nil, "", err
	}
	return certPEM(der), keyPEM(k), t.SerialNumber.Text(16), nil
}

// Server issues the OpenVPN server certificate.
func (c *CA) Server(days int) (crt, key []byte, err error) {
	crt, key, _, err = leaf(c.vpn, ServerName, x509.ExtKeyUsageServerAuth, time.Now().AddDate(0, 0, days))
	return
}

// Issue creates the VPN and login certificates for one device.
func (c *CA) Issue(name string, days int) (*Bundle, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("invalid name %q", name)
	}
	if days < 1 || days > 397 {
		return nil, fmt.Errorf("invalid lifetime %d days", days)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	notAfter := time.Now().AddDate(0, 0, days).UTC().Truncate(time.Second)
	vc, vk, vs, err := leaf(c.vpn, name, x509.ExtKeyUsageClientAuth, notAfter)
	if err != nil {
		return nil, err
	}
	wc, wk, ws, err := leaf(c.web, name, x509.ExtKeyUsageClientAuth, notAfter)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(c.Dir, "client-*.key")
	if err != nil {
		return nil, err
	}
	tmp.Close()
	os.Remove(tmp.Name())
	defer os.Remove(tmp.Name())
	cmd := exec.Command("openvpn", "--tls-crypt-v2", filepath.Join(c.Dir, "tls-crypt-v2.key"), "--genkey", "tls-crypt-v2-client", tmp.Name())
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("openvpn --genkey: %v: %s", err, out)
	}
	tc, err := os.ReadFile(tmp.Name())
	if err != nil {
		return nil, err
	}
	list, err := c.load()
	if err != nil {
		return nil, err
	}
	list[vs] = issued{Name: name, NotAfter: notAfter}
	list[ws] = issued{Name: name, NotAfter: notAfter}
	if err := c.save(list); err != nil {
		return nil, err
	}
	ca := certPEM(c.vpn.cert.Raw)
	return &Bundle{CA: string(ca), VPNCert: string(vc), VPNKey: string(vk), TLSCryptV2: string(tc), VPNSerial: vs,
		WebCert: string(wc), WebKey: string(wk), WebSerial: ws, NotAfter: notAfter}, nil
}

// Revoke adds the serials to the CRL that OpenVPN checks on every handshake.
func (c *CA) Revoke(serials []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	list, err := c.load()
	if err != nil {
		return err
	}
	for _, s := range serials {
		e, ok := list[s]
		if !ok {
			return fmt.Errorf("unknown serial %q", s)
		}
		if e.Revoked.IsZero() {
			e.Revoked = time.Now().UTC()
			list[s] = e
		}
	}
	if err := c.save(list); err != nil {
		return err
	}
	return c.writeCRL(list)
}

func (c *CA) load() (map[string]issued, error) {
	list := map[string]issued{}
	b, err := os.ReadFile(filepath.Join(c.Dir, "issued.json"))
	if errors.Is(err, os.ErrNotExist) {
		return list, nil
	}
	if err != nil {
		return nil, err
	}
	return list, json.Unmarshal(b, &list)
}

func (c *CA) save(list map[string]issued) error {
	b, err := json.MarshalIndent(list, "", " ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(c.Dir, "issued.json"), b, 0o600)
}

func (c *CA) writeCRL(list map[string]issued) error {
	var entries []x509.RevocationListEntry
	for s, e := range list {
		if e.Revoked.IsZero() {
			continue
		}
		n, ok := new(big.Int).SetString(s, 16)
		if !ok {
			return fmt.Errorf("bad serial %q", s)
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: e.Revoked})
	}
	// An expired CRL would lock everybody out, so it lives as long as the CA.
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(time.Now().UnixNano()), ThisUpdate: time.Now().Add(-time.Hour),
		NextUpdate: c.vpn.cert.NotAfter, RevokedCertificateEntries: entries,
	}, c.vpn.cert, c.vpn.key)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(c.Public, "crl.pem"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o644)
}
