// Package config is the on-disk configuration written by the setup wizard.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
)

const DefaultPath = "/etc/vpnportal/config.json"

const (
	TLSAuto  = "auto"  // TLS-ALPN-01 inside the portal (port 443 must be open to the world)
	TLSDNS   = "dns"   // DNS-01 through Cloudflare, renewed by a separate timer
	TLSFiles = "files" // certificate and key managed outside this program
)

type Config struct {
	Domain string `json:"domain"`
	Listen string `json:"listen"`

	TLSMode  string `json:"tls_mode"`
	TLSCert  string `json:"tls_cert,omitempty"`
	TLSKey   string `json:"tls_key,omitempty"`
	ACMEDir  string `json:"acme_directory,omitempty"` // empty means Let's Encrypt
	ACMEData string `json:"acme_data"`
	// Set by the wizard only after the operator agrees to the CA's terms.
	ACMEAcceptTOS bool `json:"acme_accept_tos"`

	CloudflareTokenFile string `json:"cloudflare_token_file,omitempty"`
	CloudflareAPI       string `json:"cloudflare_api,omitempty"`

	VPNRemote  string   `json:"vpn_remote"`
	VPNPort    int      `json:"vpn_port"`
	Routes     []string `json:"routes"`
	DeviceDays int      `json:"device_days"`
	MaxDevices int      `json:"max_devices"`

	StateDir     string `json:"state_dir"`
	PublicDir    string `json:"public_dir"` // ca.crt, web-ca.crt, crl.pem
	SignerSocket string `json:"signer_socket"`

	OIDCSecretFile string `json:"oidc_secret_file"`
	AuthBackend    string `json:"auth_backend"`

	Google Google `json:"google"`
}

type Google struct {
	ClientID         string `json:"client_id,omitempty"`
	ClientSecretFile string `json:"client_secret_file,omitempty"`
	// Overridable for tests. Empty means Google's published endpoints.
	AuthURL  string `json:"auth_url,omitempty"`
	TokenURL string `json:"token_url,omitempty"`
	JWKSURL  string `json:"jwks_url,omitempty"`
}

func (c *Config) Issuer() string { return "https://" + c.Domain }

func (c *Config) Defaults() {
	def := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	def(&c.Listen, ":443")
	def(&c.TLSMode, TLSFiles)
	def(&c.ACMEData, "/var/lib/vpnportal-acme")
	def(&c.VPNRemote, c.Domain)
	def(&c.StateDir, "/var/lib/vpnportal")
	def(&c.PublicDir, "/var/lib/vpnportal-pub")
	def(&c.SignerSocket, "/run/vpnportal-signer/signer.sock")
	def(&c.OIDCSecretFile, "/etc/vpnportal/oidc-client-secret")
	def(&c.AuthBackend, "http://127.0.0.1:9000")
	if c.VPNPort == 0 {
		c.VPNPort = 1194
	}
	if c.DeviceDays == 0 {
		c.DeviceDays = 180
	}
	if c.MaxDevices == 0 {
		c.MaxDevices = 5
	}
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// ValidHost rejects anything that could break out of a generated config line.
func ValidHost(s string) bool { return hostRE.MatchString(s) }

func (c *Config) Validate() error {
	if !ValidHost(c.Domain) {
		return fmt.Errorf("invalid domain %q", c.Domain)
	}
	if !ValidHost(c.VPNRemote) {
		return fmt.Errorf("invalid VPN remote %q", c.VPNRemote)
	}
	if c.VPNPort < 1 || c.VPNPort > 65535 {
		return fmt.Errorf("invalid VPN port %d", c.VPNPort)
	}
	switch c.TLSMode {
	case TLSAuto, TLSDNS:
		if !c.ACMEAcceptTOS {
			return fmt.Errorf("the certificate authority's terms were not accepted")
		}
	case TLSFiles:
		if c.TLSCert == "" || c.TLSKey == "" {
			return fmt.Errorf("tls_cert and tls_key are required")
		}
	default:
		return fmt.Errorf("unknown tls_mode %q", c.TLSMode)
	}
	return nil
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	c.Defaults()
	return c, c.Validate()
}
