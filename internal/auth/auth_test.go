package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1, last six digits.
func TestTOTP(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 2000000000: "279037"} {
		if got := TOTPCode(secret, unix/30); got != want {
			t.Errorf("at %d: got %s want %s", unix, got, want)
		}
	}
	now := Step(time.Now())
	if _, ok := VerifyTOTP(secret, TOTPCode(secret, now), now); ok {
		t.Error("replayed step accepted")
	}
}

func TestPassword(t *testing.T) {
	h := HashPassword("correct horse battery")
	if !VerifyPassword(h, "correct horse battery") || VerifyPassword(h, "wrong") || VerifyPassword("", "wrong") {
		t.Fatal("password verification is wrong")
	}
}

func TestThrottle(t *testing.T) {
	var th Throttle
	for range 5 {
		if !th.Take("user:a") {
			t.Fatal("locked too early")
		}
	}
	if th.Take("user:a") {
		t.Fatal("not locked")
	}
}

func TestGoogleIDToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	sign := func(claims map[string]any) string {
		h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k"})
		c, _ := json.Marshal(claims)
		msg := enc(h) + "." + enc(c)
		sum := sha256.Sum256([]byte(msg))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		return msg + "." + enc(sig)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kid": "k", "n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}}})
	}))
	defer srv.Close()
	g := &Google{ClientID: "me", JWKSURL: srv.URL}
	claims := func(change string, v any) map[string]any {
		c := map[string]any{"iss": "https://accounts.google.com", "aud": "me", "sub": "1", "email": "a@example.com",
			"email_verified": true, "nonce": "n", "exp": time.Now().Add(time.Minute).Unix()}
		if change != "" {
			c[change] = v
		}
		return c
	}
	if id, err := g.verify(context.Background(), sign(claims("", nil)), "n"); err != nil || id.Email != "a@example.com" {
		t.Fatal(id, err)
	}
	for change, v := range map[string]any{"iss": "https://evil.example", "aud": "other", "nonce": "x", "email_verified": false, "exp": 1} {
		if _, err := g.verify(context.Background(), sign(claims(change, v)), "n"); err == nil {
			t.Errorf("accepted bad %s", change)
		}
	}
}
