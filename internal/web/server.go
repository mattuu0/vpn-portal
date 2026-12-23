// Package web is the portal: the admin console, device downloads and the
// certificate (mTLS) OpenID provider that openvpn-auth-oauth2 logs in against.
package web

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mattuu0/vpn-portal/internal/auth"
	"github.com/mattuu0/vpn-portal/internal/config"
	"github.com/mattuu0/vpn-portal/internal/pki"
	"github.com/mattuu0/vpn-portal/internal/store"
)

//go:embed templates/*.html static/app.css static/passkey.js
var files embed.FS

// Signer is the part of the signer process the portal may use.
type Signer interface {
	Issue(name string, days int) (*pki.Bundle, error)
	Revoke(serials ...string) error
}

type session struct {
	user          string
	created, seen time.Time
}

type Server struct {
	cfg      *config.Config
	store    *store.Store
	signer   Signer
	google   *auth.Google
	throttle auth.Throttle
	pages    map[string]*template.Template

	mu          sync.Mutex
	sessions    map[string]*session
	states      map[string]oauthState
	pending     map[string]*download // freshly issued devices, memory only
	passkeys    *webauthn.WebAuthn
	pendingKeys map[string]*ceremony // passkey challenges, single use

	oidcSecret string
	signKey    *rsa.PrivateKey
	codes      map[string]grant
}

func secretFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func New(cfg *config.Config, st *store.Store, signer Signer) (*Server, error) {
	s := &Server{cfg: cfg, store: st, signer: signer, sessions: map[string]*session{}, states: map[string]oauthState{},
		pending: map[string]*download{}, pendingKeys: map[string]*ceremony{}, codes: map[string]grant{}}
	var err error
	if s.oidcSecret, err = secretFile(cfg.OIDCSecretFile); err != nil {
		return nil, err
	}
	if len(s.oidcSecret) < 32 {
		return nil, errors.New("OIDC client secret is too short")
	}
	// ID tokens are consumed at once, so a fresh key per start is enough.
	if s.signKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return nil, err
	}
	if g := cfg.Google; g.ClientID != "" {
		secret, err := secretFile(g.ClientSecretFile)
		if err != nil {
			return nil, err
		}
		s.google = &auth.Google{ClientID: g.ClientID, Secret: secret, Redirect: cfg.Issuer() + "/login/google/callback",
			AuthURL: g.AuthURL, TokenURL: g.TokenURL, JWKSURL: g.JWKSURL}
	}
	s.passkeys, err = webauthn.New(&webauthn.Config{RPID: cfg.Domain, RPDisplayName: "VPN " + cfg.Domain,
		RPOrigins: []string{cfg.Issuer()},
		AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred}})
	if err != nil {
		return nil, err
	}
	return s, s.parseTemplates()
}

// Handler is the full routing table.
func (s *Server) Handler() (http.Handler, error) {
	backend, err := url.Parse(s.cfg.AuthBackend)
	if err != nil {
		return nil, err
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(backend)
		p.SetXForwarded()
		p.Out.Host = p.In.Host
		// Portal cookies stay in the portal; the authenticator keeps its own.
		cookies := p.In.Cookies()
		p.Out.Header.Del("Cookie")
		for _, c := range cookies {
			if c.Name != sessionCookie && c.Name != stateCookie {
				p.Out.AddCookie(c)
			}
		}
	}}

	app := http.NewServeMux()
	app.HandleFunc("GET /static/app.css", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, files, "static/app.css")
	})
	app.HandleFunc("GET /static/passkey.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, files, "static/passkey.js")
	})
	app.HandleFunc("GET /login", s.loginPage)
	app.HandleFunc("POST /login/begin", s.loginBegin)
	app.HandleFunc("POST /login/finish", s.loginFinish)
	app.HandleFunc("GET /login/google", s.googleStart)
	app.HandleFunc("GET /login/google/callback", s.googleCallback)
	app.HandleFunc("POST /logout", s.logout)
	app.HandleFunc("GET /invite/{token}", s.invitePage)
	app.HandleFunc("POST /invite/{token}/begin", s.inviteBegin)
	app.HandleFunc("POST /invite/{token}/finish", s.inviteFinish)
	app.Handle("GET /passkeys", s.user(s.passkeyPage))
	app.Handle("POST /passkeys/begin", s.user(s.passkeyBegin))
	app.Handle("POST /passkeys/finish", s.user(s.passkeyFinish))
	app.Handle("POST /passkeys/{id}/delete", s.user(s.passkeyDelete))

	app.Handle("GET /{$}", s.user(s.home))
	app.Handle("GET /install", s.user(s.install))
	app.Handle("GET /devices", s.user(s.devices))
	app.Handle("POST /devices", s.user(s.deviceAdd))
	app.Handle("GET /devices/{id}", s.user(s.deviceShow))
	app.Handle("GET /devices/{id}/{file}", s.user(s.deviceFile))
	app.Handle("POST /devices/{id}/rename", s.user(s.deviceRename))
	app.Handle("POST /devices/{id}/revoke", s.user(s.deviceRevoke))

	app.Handle("GET /users", s.admin(s.users))
	app.Handle("POST /users", s.admin(s.userAdd))
	app.Handle("GET /users/{name}", s.admin(s.userShow))
	app.Handle("POST /users/{name}/{action}", s.admin(s.userAction))
	app.Handle("GET /audit", s.admin(s.audit))

	root := http.NewServeMux()
	root.HandleFunc("GET /.well-known/openid-configuration", s.discovery)
	root.HandleFunc("GET /jwks", s.jwks)
	root.HandleFunc("GET /authorize", s.authorize)
	root.HandleFunc("POST /authorize", s.authorize)
	root.HandleFunc("POST /token", s.token)
	root.Handle("/oauth2/", proxy)
	root.Handle("/", s.headers(app))

	csrf := http.NewCrossOriginProtection()
	if err := csrf.AddTrustedOrigin(s.cfg.Issuer()); err != nil {
		return nil, err
	}
	hsts := csrf.Handler(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		hsts.ServeHTTP(w, r)
	}), nil
}

func (s *Server) headers(next http.Handler) http.Handler {
	formAction := "'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self' data:; form-action "+formAction+"; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// TLSConfig asks for (but does not require) a login certificate. The web CA is
// only ever used for authentication, never trusted by clients.
func (s *Server) TLSConfig(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*tls.Config, error) {
	pem, err := os.ReadFile(filepath.Join(s.cfg.PublicDir, "web-ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("web CA certificate is invalid")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: getCert, ClientCAs: pool,
		ClientAuth: tls.VerifyClientCertIfGiven, NextProtos: []string{"h2", "http/1.1"}}, nil
}

// FileCertificate reloads the certificate when the files change on disk.
func FileCertificate(certPath, keyPath string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var mu sync.Mutex
	var cached *tls.Certificate
	var stamp, checked time.Time
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if cached != nil && time.Since(checked) < time.Minute {
			return cached, nil
		}
		checked = time.Now()
		fi, err := os.Stat(certPath)
		if err != nil {
			if cached != nil {
				return cached, nil
			}
			return nil, err
		}
		if cached == nil || !fi.ModTime().Equal(stamp) {
			c, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				if cached != nil { // half-written renewal: keep serving the old one
					log.Printf("certificate reload: %v", err)
					return cached, nil
				}
				return nil, err
			}
			cached, stamp = &c, fi.ModTime()
		}
		return cached, nil
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
