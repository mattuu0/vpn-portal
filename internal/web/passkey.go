package web

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/mattuu0/vpn-portal/internal/auth"
	"github.com/mattuu0/vpn-portal/internal/store"
)

const (
	ceremonyCookie = "__Host-ceremony"
	ceremonyLife   = 5 * time.Minute
	maxPasskeys    = 10
)

// ceremony is one pending passkey step. It is bound to the browser by a cookie
// and used at most once.
type ceremony struct {
	kind   string // "invite", "login", "code" or "add"
	user   string
	invite string // digest of the invite token
	hash   string // password hash to store when the invite completes
	handle []byte
	data   webauthn.SessionData
	exp    time.Time
}

type passkeyUser struct{ u *store.User }

func (p passkeyUser) WebAuthnID() []byte          { return p.u.Handle }
func (p passkeyUser) WebAuthnName() string        { return p.u.Email }
func (p passkeyUser) WebAuthnDisplayName() string { return p.u.Email }
func (p passkeyUser) WebAuthnCredentials() []webauthn.Credential {
	list := make([]webauthn.Credential, len(p.u.Passkeys))
	for i, k := range p.u.Passkeys {
		list[i] = k.Credential
	}
	return list
}

// needsPasskey is true for a password account that has no second factor left to
// migrate to: it may only register one.
func needsPasskey(u *store.User) bool {
	return u.Login == store.LoginPassword && len(u.Passkeys) == 0
}

func newHandle() []byte {
	b := make([]byte, 64)
	rand.Read(b)
	return b
}

func (s *Server) keep(w http.ResponseWriter, c *ceremony) bool {
	id := auth.Token()
	c.exp = time.Now().Add(ceremonyLife)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.pendingKeys {
		if time.Now().After(v.exp) {
			delete(s.pendingKeys, k)
		}
	}
	if len(s.pendingKeys) >= 1000 {
		jsonError(w, http.StatusTooManyRequests, "しばらくしてからやり直してください")
		return false
	}
	s.pendingKeys[id] = c
	cookie(w, ceremonyCookie, id, int(ceremonyLife.Seconds()))
	return true
}

func (s *Server) take(w http.ResponseWriter, r *http.Request, kinds ...string) *ceremony {
	ck, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return nil
	}
	cookie(w, ceremonyCookie, "", -1)
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.pendingKeys[ck.Value]
	delete(s.pendingKeys, ck.Value)
	if c == nil || time.Now().After(c.exp) || !slices.Contains(kinds, c.kind) {
		return nil
	}
	return c
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

const retry = "時間切れか、手順が中断されました。もう一度やり直してください"

type request struct {
	Email      string          `json:"email"`
	Password   string          `json:"password"`
	Confirm    string          `json:"confirm"`
	Code       string          `json:"code"`
	Label      string          `json:"label"`
	Credential json.RawMessage `json:"credential"`
}

func readJSON(w http.ResponseWriter, r *http.Request) (request, bool) {
	var req request
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		jsonError(w, http.StatusUnsupportedMediaType, "不正なリクエストです")
		return req, false
	}
	b, err := io.ReadAll(r.Body)
	if err == nil {
		err = json.Unmarshal(b, &req)
	}
	if err != nil {
		jsonError(w, http.StatusBadRequest, "不正なリクエストです")
		return req, false
	}
	return req, true
}

// register starts the creation of a passkey for u, which must have a handle.
func (s *Server) register(w http.ResponseWriter, u *store.User, c *ceremony) {
	pu := passkeyUser{u}
	options, data, err := s.passkeys.BeginRegistration(pu,
		webauthn.WithExclusions(webauthn.Credentials(pu.WebAuthnCredentials()).CredentialDescriptors()))
	if err != nil {
		log.Printf("passkey registration: %v", err)
		jsonError(w, http.StatusInternalServerError, "パスキーの登録を始められませんでした")
		return
	}
	c.user, c.handle, c.data = u.Name, u.Handle, *data
	if s.keep(w, c) {
		writeJSON(w, http.StatusOK, options)
	}
}

// created verifies the browser's answer and returns the new passkey.
func (s *Server) created(u *store.User, c *ceremony, req request) (store.Passkey, error) {
	var none store.Passkey
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		return none, err
	}
	cred, err := s.passkeys.CreateCredential(passkeyUser{u}, c.data, parsed)
	if err != nil {
		return none, err
	}
	return store.Passkey{Label: cleanLabel(req.Label, "パスキー"), Created: time.Now().UTC(), Credential: *cred}, nil
}

func (s *Server) inviteBegin(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	u := s.invited(token)
	req, ok := readJSON(w, r)
	if !ok {
		return
	}
	if u == nil {
		jsonError(w, http.StatusNotFound, "招待リンクが無効か、期限切れです")
		return
	}
	if err := auth.CheckPasswordPolicy(req.Password); err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Password != req.Confirm {
		jsonError(w, http.StatusBadRequest, "パスワードが一致しません")
		return
	}
	// The invite replaces every passkey, so none is excluded here.
	fresh := *u
	fresh.Passkeys = nil
	if len(fresh.Handle) == 0 {
		fresh.Handle = newHandle()
	}
	s.register(w, &fresh, &ceremony{kind: "invite", invite: auth.Digest(token), hash: auth.HashPassword(req.Password)})
}

func (s *Server) inviteFinish(w http.ResponseWriter, r *http.Request) {
	u := s.invited(r.PathValue("token"))
	req, ok := readJSON(w, r)
	if !ok {
		return
	}
	c := s.take(w, r, "invite")
	if u == nil || c == nil || c.invite != auth.Digest(r.PathValue("token")) {
		jsonError(w, http.StatusBadRequest, retry)
		return
	}
	u.Handle, u.Passkeys = c.handle, nil
	key, err := s.created(u, c, req)
	if err != nil {
		log.Printf("passkey registration: %v", err)
		jsonError(w, http.StatusBadRequest, "パスキーを確認できませんでした")
		return
	}
	err = s.store.Update(func(d *store.Data) error {
		cur := d.ByName(u.Name)
		if cur == nil || cur.Disabled || cur.Invite != c.invite {
			return errors.New("invite already used")
		}
		cur.PassHash, cur.Handle, cur.Passkeys = c.hash, c.handle, []store.Passkey{key}
		cur.TOTP, cur.TOTPStep, cur.Invite, cur.InviteExp = "", 0, "", time.Time{}
		d.Log(cur.Name, "パスキーを登録", key.Label, clientIP(r))
		return nil
	})
	if err != nil {
		jsonError(w, http.StatusConflict, retry)
		return
	}
	s.dropSessions(u.Name)
	s.startSession(w, r, u.Name)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/"})
}

// loginBegin checks the password, then asks for the second factor.
func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	req, ok := readJSON(w, r)
	if !ok {
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	keys := []string{"user:" + email, "ip:" + clientIP(r)}
	if !s.throttle.Take(keys...) {
		jsonError(w, http.StatusTooManyRequests, "試行が多すぎます。15 分待ってからやり直してください")
		return
	}
	d, err := s.store.View()
	if err != nil {
		log.Print(err)
		jsonError(w, http.StatusInternalServerError, "内部エラーが起きました")
		return
	}
	u := d.ByEmail(email)
	hash := ""
	if u != nil && u.Login == store.LoginPassword && !u.Disabled {
		hash = u.PassHash
	}
	if !auth.VerifyPassword(hash, req.Password) {
		s.record(email, "ログイン失敗", email, clientIP(r))
		jsonError(w, http.StatusUnauthorized, "メールアドレスかパスワードが違います")
		return
	}
	if len(u.Passkeys) == 0 {
		// Accounts from 0.1.x prove the authenticator app once, then must add a passkey.
		if u.TOTP == "" {
			jsonError(w, http.StatusForbidden, "パスキーがありません。管理者に招待リンクを作り直してもらってください")
			return
		}
		if s.keep(w, &ceremony{kind: "code", user: u.Name}) {
			writeJSON(w, http.StatusOK, map[string]bool{"code": true})
		}
		return
	}
	options, data, err := s.passkeys.BeginLogin(passkeyUser{u})
	if err != nil {
		log.Printf("passkey login: %v", err)
		jsonError(w, http.StatusInternalServerError, "パスキーの確認を始められませんでした")
		return
	}
	if s.keep(w, &ceremony{kind: "login", user: u.Name, data: *data}) {
		writeJSON(w, http.StatusOK, options)
	}
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	req, ok := readJSON(w, r)
	if !ok {
		return
	}
	c := s.take(w, r, "login", "code")
	if c == nil {
		jsonError(w, http.StatusUnauthorized, retry)
		return
	}
	var email string
	err := s.store.Update(func(d *store.Data) error {
		u := d.ByName(c.user)
		if u == nil || u.Disabled || u.Login != store.LoginPassword {
			return errors.New("account is not active")
		}
		email = u.Email
		if c.kind == "code" {
			step, valid := auth.VerifyTOTP(u.TOTP, strings.TrimSpace(req.Code), u.TOTPStep)
			if !valid || len(u.Passkeys) != 0 {
				return errors.New("bad code")
			}
			u.TOTPStep = step
			return nil
		}
		parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
		if err != nil {
			return err
		}
		cred, err := s.passkeys.ValidateLogin(passkeyUser{u}, c.data, parsed)
		if err != nil {
			return err
		}
		if cred.Authenticator.CloneWarning {
			return errors.New("passkey counter went backwards: possible copy")
		}
		for i := range u.Passkeys {
			if string(u.Passkeys[i].Credential.ID) == string(cred.ID) {
				u.Passkeys[i].Credential, u.Passkeys[i].Used = *cred, time.Now().UTC()
				return nil
			}
		}
		return errors.New("unknown passkey")
	})
	if err != nil {
		log.Printf("second factor for %s: %v", c.user, err)
		s.record(email, "ログイン失敗", email, clientIP(r))
		jsonError(w, http.StatusUnauthorized, "2 要素目を確認できませんでした")
		return
	}
	s.throttle.Reset("user:"+email, "ip:"+clientIP(r))
	s.startSession(w, r, c.user)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/"})
}

type passkeyRow struct {
	ID, Label     string
	Created, Used time.Time
}

func (s *Server) passkeyPage(w http.ResponseWriter, r *http.Request, u *store.User) {
	s.renderPasskeys(w, u, http.StatusOK, "")
}

func (s *Server) renderPasskeys(w http.ResponseWriter, u *store.User, status int, msg string) {
	if u.Login != store.LoginPassword {
		s.message(w, http.StatusNotFound, u, "パスキーは使いません", "このアカウントの 2 要素認証は Google 側で設定します。")
		return
	}
	var rows []passkeyRow
	for _, k := range u.Passkeys {
		rows = append(rows, passkeyRow{base64.RawURLEncoding.EncodeToString(k.Credential.ID), k.Label, k.Created, k.Used})
	}
	s.render(w, status, "passkeys", page{Title: "パスキー", User: u, Nav: "passkeys", Error: msg,
		Data: map[string]any{"Keys": rows, "Required": needsPasskey(u)}})
}

// confirm asks for the password again, so an open session alone cannot add or
// remove a passkey.
func (s *Server) confirm(u *store.User, password string) bool {
	key := "user:" + u.Email
	if !s.throttle.Take(key) || !auth.VerifyPassword(u.PassHash, password) {
		return false
	}
	s.throttle.Reset(key)
	return true
}

func (s *Server) passkeyBegin(w http.ResponseWriter, r *http.Request, u *store.User) {
	req, ok := readJSON(w, r)
	if !ok {
		return
	}
	if u.Login != store.LoginPassword || len(u.Passkeys) >= maxPasskeys {
		jsonError(w, http.StatusConflict, "これ以上は追加できません")
		return
	}
	if !s.confirm(u, req.Password) {
		jsonError(w, http.StatusUnauthorized, "パスワードが違います")
		return
	}
	if len(u.Handle) == 0 {
		u.Handle = newHandle()
	}
	s.register(w, u, &ceremony{kind: "add"})
}

func (s *Server) passkeyFinish(w http.ResponseWriter, r *http.Request, u *store.User) {
	req, ok := readJSON(w, r)
	if !ok {
		return
	}
	c := s.take(w, r, "add")
	if c == nil || c.user != u.Name {
		jsonError(w, http.StatusBadRequest, retry)
		return
	}
	u.Handle = c.handle
	key, err := s.created(u, c, req)
	if err != nil {
		log.Printf("passkey registration: %v", err)
		jsonError(w, http.StatusBadRequest, "パスキーを確認できませんでした")
		return
	}
	err = s.store.Update(func(d *store.Data) error {
		cur := d.ByName(u.Name)
		if cur == nil || cur.Disabled {
			return errors.New("account is not active")
		}
		cur.Handle, cur.Passkeys = c.handle, append(cur.Passkeys, key)
		cur.TOTP, cur.TOTPStep = "", 0 // the passkey replaces the authenticator app
		d.Log(cur.Name, "パスキーを登録", key.Label, clientIP(r))
		return nil
	})
	if err != nil {
		jsonError(w, http.StatusConflict, retry)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/passkeys"})
}

func (s *Server) passkeyDelete(w http.ResponseWriter, r *http.Request, u *store.User) {
	if u.Login != store.LoginPassword || !s.confirm(u, r.PostFormValue("password")) {
		s.renderPasskeys(w, u, http.StatusUnauthorized, "パスワードが違います")
		return
	}
	err := s.store.Update(func(d *store.Data) error {
		cur := d.ByName(u.Name)
		if cur == nil || len(cur.Passkeys) <= 1 {
			return errors.New("last passkey")
		}
		i := slices.IndexFunc(cur.Passkeys, func(k store.Passkey) bool {
			return base64.RawURLEncoding.EncodeToString(k.Credential.ID) == r.PathValue("id")
		})
		if i < 0 {
			return errors.New("no such passkey")
		}
		d.Log(cur.Name, "パスキーを削除", cur.Passkeys[i].Label, clientIP(r))
		cur.Passkeys = slices.Delete(cur.Passkeys, i, i+1)
		return nil
	})
	if err != nil {
		s.renderPasskeys(w, u, http.StatusConflict, "最後のパスキーは削除できません。先に別のパスキーを追加してください")
		return
	}
	http.Redirect(w, r, "/passkeys", http.StatusSeeOther)
}
