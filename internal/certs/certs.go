// Package certs obtains the portal's public TLS certificate.
package certs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/mattuu0/vpn-portal/internal/config"
)

// Auto obtains and renews certificates inside the portal (TLS-ALPN-01).
func Auto(cfg *config.Config) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), []string) {
	m := &autocert.Manager{
		Prompt:     func(string) bool { return cfg.ACMEAcceptTOS },
		HostPolicy: autocert.HostWhitelist(cfg.Domain),
		Cache:      autocert.DirCache(filepath.Join(cfg.StateDir, "acme")),
	}
	if cfg.ACMEDir != "" {
		m.Client = &acme.Client{DirectoryURL: cfg.ACMEDir}
	}
	return m.GetCertificate, []string{acme.ALPNProto}
}

// Paths are where the DNS mode keeps the current certificate.
func Paths(cfg *config.Config) (crt, key string) {
	return filepath.Join(cfg.ACMEData, "fullchain.pem"), filepath.Join(cfg.ACMEData, "privkey.pem")
}

// due renews in the last third of the lifetime, so shorter certificates work.
func due(crtPath, domain string) bool {
	b, err := os.ReadFile(crtPath)
	if err != nil {
		return true
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return true
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil || c.VerifyHostname(domain) != nil {
		return true
	}
	return time.Until(c.NotAfter) < c.NotAfter.Sub(c.NotBefore)/3
}

func loadKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, err
		}
		return k, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
	}
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, errors.New("invalid ACME account key")
	}
	return x509.ParseECPrivateKey(p.Bytes)
}

// RenewDNS runs DNS-01 through Cloudflare when the certificate is due. It needs
// no open ports, so it works behind a country filter.
func RenewDNS(ctx context.Context, cfg *config.Config, waitDNS bool) error {
	crtPath, keyPath := Paths(cfg)
	if !due(crtPath, cfg.Domain) {
		return nil
	}
	token, err := os.ReadFile(cfg.CloudflareTokenFile)
	if err != nil {
		return err
	}
	cf := &cloudflare{api: cfg.CloudflareAPI, token: strings.TrimSpace(string(token))}
	if cf.api == "" {
		cf.api = "https://api.cloudflare.com/client/v4"
	}
	account, err := loadKey(filepath.Join(cfg.ACMEData, "account.key"))
	if err != nil {
		return err
	}
	client := &acme.Client{Key: account, DirectoryURL: cfg.ACMEDir}
	if _, err := client.Register(ctx, &acme.Account{}, func(string) bool { return cfg.ACMEAcceptTOS }); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("ACME register: %w", err)
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(cfg.Domain))
	if err != nil {
		return fmt.Errorf("ACME order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		if err := solve(ctx, client, cf, u, cfg.Domain, waitDNS); err != nil {
			return err
		}
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return fmt.Errorf("ACME order: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{cfg.Domain}}, crypto.Signer(key))
	if err != nil {
		return err
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return fmt.Errorf("ACME finalize: %w", err)
	}
	var full bytes.Buffer
	for _, der := range chain {
		pem.Encode(&full, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	// Key first: the portal reloads when the certificate's timestamp changes.
	if err := replace(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o640); err != nil {
		return err
	}
	log.Printf("new certificate for %s", cfg.Domain)
	return replace(crtPath, full.Bytes(), 0o644)
}

func replace(path string, b []byte, mode os.FileMode) error {
	if err := os.WriteFile(path+".tmp", b, mode); err != nil {
		return err
	}
	if err := os.Chmod(path+".tmp", mode); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func solve(ctx context.Context, client *acme.Client, cf *cloudflare, authzURL, domain string, waitDNS bool) error {
	z, err := client.GetAuthorization(ctx, authzURL)
	if err != nil {
		return err
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	i := slices.IndexFunc(z.Challenges, func(c *acme.Challenge) bool { return c.Type == "dns-01" })
	if i < 0 {
		return errors.New("the CA offered no dns-01 challenge")
	}
	value, err := client.DNS01ChallengeRecord(z.Challenges[i].Token)
	if err != nil {
		return err
	}
	name := "_acme-challenge." + domain
	zone, id, err := cf.addTXT(ctx, name, value)
	if err != nil {
		return err
	}
	defer func() {
		if err := cf.delete(context.WithoutCancel(ctx), zone, id); err != nil {
			log.Printf("could not remove the challenge record %s: %v", name, err)
		}
	}()
	if waitDNS {
		for range 60 {
			got, _ := net.DefaultResolver.LookupTXT(ctx, name)
			if slices.Contains(got, value) {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
			}
		}
	}
	if _, err := client.Accept(ctx, z.Challenges[i]); err != nil {
		return err
	}
	_, err = client.WaitAuthorization(ctx, authzURL)
	return err
}

type cloudflare struct{ api, token string }

func (c *cloudflare) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.api+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var env struct {
		Success bool
		Errors  []struct{ Message string }
		Result  json.RawMessage
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&env); err != nil {
		return fmt.Errorf("cloudflare %s: %w", res.Status, err)
	}
	if !env.Success {
		return fmt.Errorf("cloudflare %s: %v", res.Status, env.Errors)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Result, out)
}

func (c *cloudflare) addTXT(ctx context.Context, name, value string) (zone, id string, err error) {
	labels := strings.Split(name, ".")
	for i := 1; i < len(labels)-1; i++ {
		var zones []struct{ ID string }
		if err := c.do(ctx, "GET", "/zones?name="+url.QueryEscape(strings.Join(labels[i:], ".")), nil, &zones); err != nil {
			return "", "", err
		}
		if len(zones) == 0 {
			continue
		}
		var rec struct{ ID string }
		err := c.do(ctx, "POST", "/zones/"+url.PathEscape(zones[0].ID)+"/dns_records",
			map[string]any{"type": "TXT", "name": name, "content": `"` + value + `"`, "ttl": 60}, &rec)
		return zones[0].ID, rec.ID, err
	}
	return "", "", fmt.Errorf("the token cannot see a zone for %s", name)
}

func (c *cloudflare) delete(ctx context.Context, zone, id string) error {
	return c.do(ctx, "DELETE", "/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(id), nil, nil)
}
