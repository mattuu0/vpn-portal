package auth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Google performs the authorization code flow with PKCE against Google.
type Google struct {
	ClientID, Secret, Redirect string
	AuthURL, TokenURL, JWKSURL string
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

var hc = &http.Client{Timeout: 10 * time.Second}

func s256(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (g *Google) LoginURL(state, nonce, verifier string) string {
	return or(g.AuthURL, "https://accounts.google.com/o/oauth2/v2/auth") + "?" + url.Values{
		"client_id": {g.ClientID}, "redirect_uri": {g.Redirect}, "response_type": {"code"},
		"scope": {"openid email"}, "state": {state}, "nonce": {nonce}, "prompt": {"select_account"},
		"code_challenge": {s256(verifier)}, "code_challenge_method": {"S256"},
	}.Encode()
}

// Identity is what a verified ID token tells us.
type Identity struct{ Subject, Email string }

func (g *Google) Exchange(ctx context.Context, code, nonce, verifier string) (Identity, error) {
	var none Identity
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {g.Redirect},
		"client_id": {g.ClientID}, "client_secret": {g.Secret}, "code_verifier": {verifier}}
	req, err := http.NewRequestWithContext(ctx, "POST", or(g.TokenURL, "https://oauth2.googleapis.com/token"), strings.NewReader(form.Encode()))
	if err != nil {
		return none, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := getJSON(req, &tok); err != nil {
		return none, err
	}
	return g.verify(ctx, tok.IDToken, nonce)
}

func getJSON(req *http.Request, v any) error {
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned %s", req.URL.Host, res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(v)
}

func (g *Google) verify(ctx context.Context, idToken, nonce string) (Identity, error) {
	var none Identity
	p := strings.Split(idToken, ".")
	if len(p) != 3 {
		return none, errors.New("malformed ID token")
	}
	dec := base64.RawURLEncoding.DecodeString
	var head struct{ Alg, Kid string }
	var claims struct {
		Iss, Aud, Sub, Email, Nonce string
		Exp                         int64
		EmailVerified               bool `json:"email_verified"`
	}
	hb, err1 := dec(p[0])
	cb, err2 := dec(p[1])
	sig, err3 := dec(p[2])
	if err := errors.Join(err1, err2, err3); err != nil {
		return none, err
	}
	if err := errors.Join(json.Unmarshal(hb, &head), json.Unmarshal(cb, &claims)); err != nil {
		return none, err
	}
	if head.Alg != "RS256" {
		return none, errors.New("unexpected signature algorithm")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", or(g.JWKSURL, "https://www.googleapis.com/oauth2/v3/certs"), nil)
	if err != nil {
		return none, err
	}
	var jwks struct {
		Keys []struct{ Kid, N, E string }
	}
	if err := getJSON(req, &jwks); err != nil {
		return none, err
	}
	for _, k := range jwks.Keys {
		if k.Kid != head.Kid {
			continue
		}
		n, err1 := dec(k.N)
		e, err2 := dec(k.E)
		if err := errors.Join(err1, err2); err != nil {
			return none, err
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		h := sha256.Sum256([]byte(p[0] + "." + p[1]))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err != nil {
			return none, err
		}
		switch {
		case claims.Iss != "https://accounts.google.com" && claims.Iss != "accounts.google.com":
			return none, errors.New("wrong issuer")
		case claims.Aud != g.ClientID:
			return none, errors.New("wrong audience")
		case time.Now().Unix() >= claims.Exp:
			return none, errors.New("expired ID token")
		case claims.Nonce != nonce:
			return none, errors.New("wrong nonce")
		case !claims.EmailVerified || claims.Sub == "" || claims.Email == "":
			return none, errors.New("email is not verified")
		}
		return Identity{claims.Sub, claims.Email}, nil
	}
	return none, errors.New("unknown signing key")
}
