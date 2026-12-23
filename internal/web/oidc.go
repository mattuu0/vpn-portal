package web

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"time"

	"github.com/mattuu0/vpn-portal/internal/auth"
)

// A minimal OpenID provider with exactly one client, openvpn-auth-oauth2.
// The user proves who they are with the login certificate on the device.

const clientID = "openvpn-auth-oauth2"

type grant struct {
	sub, nonce, challenge string
	exp                   time.Time
}

var b64 = base64.RawURLEncoding.EncodeToString

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) kid() string {
	h := sha256.Sum256(s.signKey.N.Bytes())
	return b64(h[:8])
}

func (s *Server) sign(claims map[string]any) (string, error) {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": s.kid()})
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	msg := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(msg))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.signKey, crypto.SHA256, sum[:])
	return msg + "." + b64(sig), err
}

func (s *Server) discovery(w http.ResponseWriter, r *http.Request) {
	i := s.cfg.Issuer()
	writeJSON(w, 200, map[string]any{"issuer": i, "authorization_endpoint": i + "/authorize",
		"token_endpoint": i + "/token", "jwks_uri": i + "/jwks", "response_types_supported": []string{"code"},
		"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported": []string{"openid", "profile"}, "code_challenge_methods_supported": []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"}})
}

func (s *Server) jwks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"keys": []any{map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": s.kid(),
		"n": b64(s.signKey.N.Bytes()), "e": b64(big.NewInt(int64(s.signKey.E)).Bytes())}}})
}

// certUser returns the account a verified login certificate belongs to, if
// that account and that exact device are still active.
func (s *Server) certUser(r *http.Request) (name, label string, ok bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return "", "", false
	}
	leaf := r.TLS.VerifiedChains[0][0]
	d, err := s.store.View()
	if err != nil {
		return "", "", false
	}
	u := d.ByName(leaf.Subject.CommonName)
	if u == nil || u.Disabled {
		return "", "", false
	}
	sn := leaf.SerialNumber.Text(16)
	for _, dev := range u.Devices {
		if dev.WebSerial == sn && dev.Active() {
			return u.Name, dev.Label, true
		}
	}
	return "", "", false
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect := s.cfg.Issuer() + "/oauth2/callback"
	if q.Get("client_id") != clientID || q.Get("redirect_uri") != redirect || q.Get("response_type") != "code" {
		http.Error(w, "不正なリクエストです", http.StatusBadRequest)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	name, label, ok := s.certUser(r)
	if !ok {
		s.render(w, http.StatusForbidden, "connect", page{Title: "VPN ログイン", Error: "この端末の証明書がないか、無効になっています。ポータルで端末を追加して、証明書を入れてからブラウザを開き直してください。"})
		return
	}
	if r.Method == http.MethodGet {
		s.render(w, http.StatusOK, "connect", page{Title: "VPN ログイン", Data: map[string]any{"Name": name, "Label": label, "Action": "/authorize?" + q.Encode()}})
		return
	}
	if r.Header.Get("Origin") != s.cfg.Issuer() {
		http.Error(w, "別のサイトからの操作は受け付けません", http.StatusForbidden)
		return
	}
	code := auth.Token()
	s.mu.Lock()
	for k, g := range s.codes {
		if time.Now().After(g.exp) {
			delete(s.codes, k)
		}
	}
	s.codes[code] = grant{name, q.Get("nonce"), q.Get("code_challenge"), time.Now().Add(time.Minute)}
	s.mu.Unlock()
	s.record(name, "VPN にログイン", label, clientIP(r))
	http.Redirect(w, r, redirect+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusSeeOther)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	id, pass, ok := r.BasicAuth()
	if ok {
		id, _ = url.QueryUnescape(id)
		pass, _ = url.QueryUnescape(pass)
	} else {
		id, pass = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	if id != clientID || subtle.ConstantTimeCompare([]byte(pass), []byte(s.oidcSecret)) != 1 {
		writeJSON(w, 401, map[string]string{"error": "invalid_client"})
		return
	}
	code := r.PostFormValue("code")
	s.mu.Lock()
	g, found := s.codes[code]
	delete(s.codes, code) // single use
	s.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if !found || time.Now().After(g.exp) || r.PostFormValue("grant_type") != "authorization_code" ||
		r.PostFormValue("redirect_uri") != s.cfg.Issuer()+"/oauth2/callback" || (g.challenge != "" && b64(sum[:]) != g.challenge) {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now()
	claims := map[string]any{"iss": s.cfg.Issuer(), "sub": g.sub, "aud": clientID, "iat": now.Unix(), "auth_time": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "preferred_username": g.sub, "name": g.sub}
	if g.nonce != "" {
		claims["nonce"] = g.nonce
	}
	idToken, err := s.sign(claims)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"access_token": auth.Token(), "token_type": "Bearer", "expires_in": 300, "id_token": idToken})
}
