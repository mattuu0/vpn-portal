package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mattuu0/vpn-portal/internal/auth"
	"github.com/mattuu0/vpn-portal/internal/pki"
	"github.com/mattuu0/vpn-portal/internal/store"
)

const inviteLife = 48 * time.Hour

// Invite sets a fresh single-use link on a password account. Existing
// credentials stay until the link is used; see Reset.
func Invite(u *store.User) (token string) {
	token = auth.Token()
	u.Invite, u.InviteExp = auth.Digest(token), time.Now().Add(inviteLife).UTC()
	return token
}

// Reset removes every way of signing in, for a lost or stolen device.
func Reset(u *store.User) { u.PassHash, u.TOTP, u.TOTPStep, u.Passkeys = "", "", 0, nil }

func (s *Server) home(w http.ResponseWriter, r *http.Request, u *store.User) {
	d, err := s.store.View()
	if err != nil {
		s.fail(w, err)
		return
	}
	devices := 0
	for _, x := range d.Users {
		for _, dev := range x.Devices {
			if dev.Active() {
				devices++
			}
		}
	}
	s.render(w, http.StatusOK, "home", page{Title: "ホーム", User: u, Nav: "home",
		Data: map[string]any{"Users": len(d.Users), "Devices": devices, "Domain": s.cfg.Domain}})
}

func (s *Server) users(w http.ResponseWriter, r *http.Request, u *store.User) {
	s.renderUsers(w, r, u, http.StatusOK, "")
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, u *store.User, status int, msg string) {
	d, err := s.store.View()
	if err != nil {
		s.fail(w, err)
		return
	}
	q := strings.ToLower(r.URL.Query().Get("q"))
	list := slices.DeleteFunc(d.Users, func(x *store.User) bool {
		return !strings.Contains(x.Email, q) && !strings.Contains(x.Name, q)
	})
	s.render(w, status, "users", page{Title: "ユーザー", User: u, Nav: "users", Error: msg, Query: q,
		Data: map[string]any{"List": list, "Google": s.google != nil}})
}

func (s *Server) userAdd(w http.ResponseWriter, r *http.Request, u *store.User) {
	var token, name string
	err := s.store.Update(func(d *store.Data) error {
		login := r.PostFormValue("login")
		if login == store.LoginGoogle && s.google == nil {
			return errors.New("この設定では Google ログインを使えません")
		}
		n, err := d.Add(r.PostFormValue("email"), login, r.PostFormValue("admin") == "on")
		if err != nil {
			return err
		}
		if custom := strings.ToLower(strings.TrimSpace(r.PostFormValue("name"))); custom != "" && custom != n.Name {
			if !pki.ValidName(custom) || d.ByName(custom) != nil {
				return errors.New("ユーザー名は半角英数字と . _ - で、ほかと重ならないものにしてください")
			}
			n.Name = custom
		}
		if n.Login == store.LoginPassword {
			token = Invite(n)
		}
		name = n.Name
		d.Log(u.Name, "ユーザーを追加", n.Email, clientIP(r))
		return nil
	})
	if err != nil {
		s.renderUsers(w, r, u, http.StatusBadRequest, err.Error())
		return
	}
	s.renderUser(w, u, name, token)
}

func (s *Server) renderUser(w http.ResponseWriter, u *store.User, name, token string) {
	d, err := s.store.View()
	if err != nil {
		s.fail(w, err)
		return
	}
	target := d.ByName(name)
	if target == nil {
		s.message(w, http.StatusNotFound, u, "ユーザーがいません", "")
		return
	}
	data := map[string]any{"Target": target}
	if token != "" {
		data["Invite"] = s.cfg.Issuer() + "/invite/" + token
	}
	s.render(w, http.StatusOK, "user", page{Title: target.Email, User: u, Nav: "users", Data: data})
}

func (s *Server) userShow(w http.ResponseWriter, r *http.Request, u *store.User) {
	s.renderUser(w, u, r.PathValue("name"), "")
}

func (s *Server) userAction(w http.ResponseWriter, r *http.Request, u *store.User) {
	name, action, ip := r.PathValue("name"), r.PathValue("action"), clientIP(r)
	if name == u.Name && action != "invite" {
		s.message(w, http.StatusConflict, u, "自分自身には実行できません", "管理者がいなくならないようにしています。")
		return
	}
	d, err := s.store.View()
	if err != nil {
		s.fail(w, err)
		return
	}
	target := d.ByName(name)
	if target == nil {
		http.NotFound(w, r)
		return
	}
	var ids []string
	for _, dev := range target.Devices {
		ids = append(ids, dev.ID)
	}
	switch action {
	case "disable", "delete":
		if err := s.revoke(u.Name, ip, name, ids...); err != nil {
			s.fail(w, err)
			return
		}
	case "revoke":
		if err := s.revoke(u.Name, ip, name, r.PostFormValue("device")); err != nil {
			s.fail(w, err)
			return
		}
	}
	var token string
	err = s.store.Update(func(d *store.Data) error {
		t := d.ByName(name)
		if t == nil {
			return errors.New("no such user")
		}
		switch action {
		case "disable":
			t.Disabled, t.Invite = true, ""
		case "enable":
			t.Disabled = false
		case "delete":
			d.Users = slices.DeleteFunc(d.Users, func(x *store.User) bool { return x.Name == name })
		case "invite":
			if t.Login != store.LoginPassword {
				return errors.New("not a password account")
			}
			// Resetting yourself before the new passkey exists could lock you out.
			if t.Name != u.Name {
				Reset(t)
			}
			token = Invite(t)
		case "revoke":
			return nil
		default:
			return errors.New("unknown action")
		}
		d.Log(u.Name, map[string]string{"disable": "ユーザーを停止", "enable": "ユーザーを再開", "delete": "ユーザーを削除", "invite": "招待リンクを発行"}[action], t.Email, ip)
		return nil
	})
	if err != nil {
		s.message(w, http.StatusBadRequest, u, "実行できませんでした", "")
		return
	}
	if action != "enable" && name != u.Name {
		s.dropSessions(name)
	}
	switch {
	case action == "delete":
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	case token != "":
		s.renderUser(w, u, name, token)
	default:
		http.Redirect(w, r, "/users/"+url.PathEscape(name), http.StatusSeeOther)
	}
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request, u *store.User) {
	d, err := s.store.View()
	if err != nil {
		s.fail(w, err)
		return
	}
	events := d.Audit
	slices.Reverse(events)
	s.render(w, http.StatusOK, "audit", page{Title: "監査ログ", User: u, Nav: "audit", Data: map[string]any{"Events": events[:min(len(events), 200)]}})
}
