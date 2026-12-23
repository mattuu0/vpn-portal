package setup

import (
	"strings"
	"testing"

	"github.com/mattuu0/vpn-portal/internal/config"
)

func TestServerConf(t *testing.T) {
	c := &config.Config{Domain: "vpn.example.com", Routes: []string{"192.0.2.10", "10.1.0.0/16"}}
	c.Defaults()
	s, err := ServerConf(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`push "route 192.0.2.10 255.255.255.255"`, `push "route 10.1.0.0 255.255.0.0"`,
		"tls-version-min 1.3", "allow-compression no", "crl-verify /var/lib/vpnportal-pub/crl.pem", "proto udp"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(s, "redirect-gateway") || strings.Contains(s, "comp-lzo") {
		t.Error("full tunnel or compression enabled")
	}
}

func TestRejectsInjection(t *testing.T) {
	for _, r := range []string{"1.2.3.4\"\nup /bin/sh", "example.com", "::1"} {
		if _, err := ParseRoute(r); err == nil {
			t.Errorf("accepted route %q", r)
		}
	}
	if config.ValidHost("a b") || config.ValidHost("x\nup y") {
		t.Error("accepted a bad host")
	}
}
