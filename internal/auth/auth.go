// Package auth has password hashing, TOTP, random tokens and login throttling.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Token returns 256 random bits as URL-safe text.
func Token() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func Digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ReadablePassword is 80 random bits without look-alike characters.
func ReadablePassword() string {
	const alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
	b := make([]byte, 16)
	rand.Read(b)
	var s strings.Builder
	for i, c := range b {
		if i > 0 && i%4 == 0 {
			s.WriteByte('-')
		}
		s.WriteByte(alphabet[int(c)%len(alphabet)]) // len is 32, so no modulo bias
	}
	return s.String()
}

const (
	argonTime   = 2
	argonMemory = 19 * 1024 // KiB, OWASP's recommended argon2id setting
	argonLen    = 32
)

// argonSlots bounds memory use on small servers.
var argonSlots = make(chan struct{}, 2)

func derive(pw string, salt []byte) []byte {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	return argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, 1, argonLen)
}

func CheckPasswordPolicy(pw string) error {
	if n := utf8.RuneCountInString(pw); n < 12 || len(pw) > 256 {
		return fmt.Errorf("パスワードは 12 文字以上にしてください")
	}
	return nil
}

func HashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	e := base64.RawStdEncoding.EncodeToString
	return "argon2id$" + e(salt) + "$" + e(derive(pw, salt))
}

// dummy makes an unknown account cost as much as a wrong password.
var dummy = sync.OnceValue(func() string { return HashPassword(Token()) })

func VerifyPassword(hash, pw string) bool {
	known := hash != ""
	if !known {
		hash = dummy()
	}
	p := strings.Split(hash, "$")
	if len(p) != 3 || p[0] != "argon2id" || len(pw) > 256 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(p[1])
	want, err2 := base64.RawStdEncoding.DecodeString(p[2])
	if err1 != nil || err2 != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derive(pw, salt), want) == 1 && known
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func NewTOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

func TOTPURL(secret, email, issuer string) string {
	return "otpauth://totp/" + url.PathEscape(issuer+":"+email) + "?secret=" + secret + "&issuer=" + url.QueryEscape(issuer)
}

// TOTPCode implements RFC 6238 with the parameters authenticator apps expect.
func TOTPCode(secret string, step int64) string {
	key, err := b32.DecodeString(secret)
	if err != nil {
		return ""
	}
	m := hmac.New(sha1.New, key)
	binary.Write(m, binary.BigEndian, uint64(step))
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:])&0x7fffffff)%1000000)
}

func Step(t time.Time) int64 { return t.Unix() / 30 }

// VerifyTOTP returns the matched step. Steps at or before last are refused.
func VerifyTOTP(secret, code string, last int64) (int64, bool) {
	now := Step(time.Now())
	for s := now - 1; s <= now+1; s++ {
		if s > last && subtle.ConstantTimeCompare([]byte(TOTPCode(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// Throttle locks a key for 15 minutes after 5 failures.
type Throttle struct {
	mu sync.Mutex
	m  map[string]*attempts
}

type attempts struct {
	n     int
	first time.Time
}

const window = 15 * time.Minute

// Take counts an attempt and reports whether it may proceed.
func (t *Throttle) Take(keys ...string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]*attempts{}
	}
	for k, a := range t.m {
		if time.Since(a.first) > window {
			delete(t.m, k)
		}
	}
	ok := true
	for _, k := range keys {
		a := t.m[k]
		if a == nil {
			a = &attempts{first: time.Now()}
			t.m[k] = a
		}
		a.n++
		limit := 5
		if strings.HasPrefix(k, "ip:") {
			limit = 20
		}
		ok = ok && a.n <= limit
	}
	return ok
}

// Reset forgets the keys after a successful login.
func (t *Throttle) Reset(keys ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range keys {
		delete(t.m, k)
	}
}
