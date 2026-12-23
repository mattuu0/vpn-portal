package certs

import (
	"crypto/tls"
	"os"
	"testing"

	"github.com/mattuu0/vpn-portal/internal/config"
)

// Runs only from test/acme/run.sh, with Pebble validating on port 5001.
func TestAutoWithPebble(t *testing.T) {
	dir := os.Getenv("PEBBLE_DIRECTORY")
	if dir == "" {
		t.Skip("needs Pebble")
	}
	cfg := &config.Config{Domain: "localhost.localdomain", StateDir: t.TempDir(), ACMEDir: dir, ACMEAcceptTOS: true}
	get, protos := Auto(cfg)
	l, err := tls.Listen("tcp", ":5001", &tls.Config{GetCertificate: get, NextProtos: protos, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	// The first handshake triggers issuance.
	c, err := tls.Dial("tcp", "127.0.0.1:5001", &tls.Config{ServerName: cfg.Domain, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	leaf := c.ConnectionState().PeerCertificates[0]
	if err := leaf.VerifyHostname(cfg.Domain); err != nil {
		t.Fatal(err)
	}
}
