package web

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/mattuu0/vpn-portal/internal/auth"
	"github.com/mattuu0/vpn-portal/internal/store"
)

const (
	sessionCookie = "__Host-session"
	stateCookie   = "__Host-oauth-state"
	idleLimit     = time.Hour
	sessionLimit  = 12 * time.Hour
)

func cookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user string) {
	token, now := auth.Token(), time.Now()
	s.mu.Lock()
	for k, v := range s.sessions {
		if now.Sub(v.seen) > idleLimit || now.Sub(v.created) > sessionLimit {
			delete(s.sessions, k)
		}
	}
	s.sessions[auth.Digest(token)] = &session{user, now, now}
	s.mu.Unlock()
	cookie(w, sessionCookie, token, 0)
	s.record(user, "ポータルにログイン", user, clientIP(r))
}

func (s *Server) record(actor, action, target, ip string) {
	if err := s.store.Update(func(d *store.Data) error { d.Log(actor, action, target, ip); return nil }); err != nil {
		log.Printf("audit: %v", err)
	}
}

// current returns the signed-in, still enabled user.
func (s *Server) current(r *http.Request) *store.User {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	key, now := auth.Digest(c.Value), time.Now()
	s.mu.Lock()
	v := s.sessions[key]
	if v == nil || now.Sub(v.seen) > idleLimit || now.Sub(v.created) > sessionLimit {
		delete(s.sessions, key)
		s.mu.Unlock()
		return nil
	}
	v.seen = now
	name := v.user
	s.mu.Unlock()
	d, err := s.store.View()
	if err != nil {
		log.Print(err)
		return nil
	}
	if u := d.ByName(name); u != nil && !u.Disabled {
		return u
	}
	return nil
}

func (s *Server) dropSessions(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if v.user == user {
			delete(s.sessions, k)
		}
	}
}

type handler func(http.ResponseWriter, *http.Request, *store.User)

func (s *Server) user(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := s.current(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if needsPasskey(u) && !strings.HasPrefix(r.URL.Path, "/passkeys") {
			http.Redirect(w, r, "/passkeys", http.StatusSeeOther)
			return
		}
		h(w, r, u)
	})
}

func (s *Server) admin(h handler) http.Handler {
	return s.user(func(w http.ResponseWriter, r *http.Request, u *store.User) {
		if !u.Admin {
			http.Error(w, "管理者だけが使えます", http.StatusForbidden)
			return
		}
		h(w, r, u)
	})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.current(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, http.StatusOK, "login", page{Title: "ログイン", Data: map[string]any{"Google": s.google != nil}})
}

func (s *Server) loginError(w http.ResponseWriter, status int, msg string) {
	s.render(w, status, "login", page{Title: "ログイン", Error: msg, Data: map[string]any{"Google": s.google != nil}})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, auth.Digest(c.Value))
		s.mu.Unlock()
	}
	cookie(w, sessionCookie, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type oauthState struct {
	nonce, verifier string
	exp             time.Time
}

func (s *Server) googleStart(w http.ResponseWriter, r *http.Request) {
	if s.google == nil {
		http.NotFound(w, r)
		return
	}
	state, st := auth.Token(), oauthState{auth.Token(), auth.Token(), time.Now().Add(10 * time.Minute)}
	s.mu.Lock()
	for k, v := range s.states {
		if time.Now().After(v.exp) {
			delete(s.states, k)
		}
	}
	full := len(s.states) >= 1000
	if !full {
		s.states[state] = st
	}
	s.mu.Unlock()
	if full {
		http.Error(w, "しばらくしてからやり直してください", http.StatusTooManyRequests)
		return
	}
	cookie(w, stateCookie, state, 600)
	http.Redirect(w, r, s.google.LoginURL(state, st.nonce, st.verifier), http.StatusSeeOther)
}

func (s *Server) googleCallback(w http.ResponseWriter, r *http.Request) {
	if s.google == nil {
		http.NotFound(w, r)
		return
	}
	state := r.URL.Query().Get("state")
	c, err := r.Cookie(stateCookie)
	s.mu.Lock()
	st, found := s.states[state]
	delete(s.states, state)
	s.mu.Unlock()
	cookie(w, stateCookie, "", -1)
	if err != nil || c.Value != state || !found || time.Now().After(st.exp) {
		s.loginError(w, http.StatusBadRequest, "もう一度ログインしてください")
		return
	}
	id, err := s.google.Exchange(r.Context(), r.URL.Query().Get("code"), st.nonce, st.verifier)
	if err != nil {
		log.Printf("google login: %v", err)
		s.loginError(w, http.StatusUnauthorized, "Google でのログインに失敗しました")
		return
	}
	var name string
	err = s.store.Update(func(d *store.Data) error {
		u := d.ByEmail(id.Email)
		if u == nil || u.Disabled || u.Login != store.LoginGoogle || (u.GoogleSub != "" && u.GoogleSub != id.Subject) {
			return errors.New("not allowed")
		}
		// Pin the account so a reassigned address cannot take it over.
		u.GoogleSub, name = id.Subject, u.Name
		return nil
	})
	if err != nil {
		s.record(id.Email, "登録されていない Google アカウント", id.Email, clientIP(r))
		s.loginError(w, http.StatusForbidden, "このアカウントは登録されていません。管理者に連絡してください")
		return
	}
	s.startSession(w, r, name)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) invited(token string) *store.User {
	d, err := s.store.View()
	if err != nil {
		log.Print(err)
		return nil
	}
	digest := auth.Digest(token)
	for _, u := range d.Users {
		if u.Invite == digest && !u.Disabled && time.Now().Before(u.InviteExp) {
			return u
		}
	}
	return nil
}

func (s *Server) invitePage(w http.ResponseWriter, r *http.Request) {
	u := s.invited(r.PathValue("token"))
	if u == nil {
		s.loginError(w, http.StatusNotFound, "招待リンクが無効か、期限切れです")
		return
	}
	s.render(w, http.StatusOK, "invite", page{Title: "アカウントの設定", Data: map[string]any{
		"Email": u.Email, "Base": "/invite/" + r.PathValue("token")}})
}
