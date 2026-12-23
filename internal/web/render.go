package web

import (
	"bytes"
	"html/template"
	"log"
	"net/http"
	"time"

	"github.com/mattuu0/vpn-portal/internal/store"
)

type page struct {
	Title, Nav, Error, Query string
	User                     *store.User
	Data                     map[string]any
}

var jst = time.FixedZone("JST", 9*60*60)

func (s *Server) parseTemplates() error {
	funcs := template.FuncMap{
		"date": func(t time.Time) string { return t.In(jst).Format("2006/01/02") },
		"time": func(t time.Time) string { return t.In(jst).Format("2006/01/02 15:04") },
		"initial": func(s string) string {
			for _, r := range s {
				return string(r)
			}
			return "?"
		},
	}
	base, err := template.New("").Funcs(funcs).ParseFS(files, "templates/layout.html", "templates/install_steps.html")
	if err != nil {
		return err
	}
	s.pages = map[string]*template.Template{}
	for _, name := range []string{"login", "invite", "connect", "home", "devices", "device", "install", "users", "user", "audit", "message", "passkeys"} {
		t, err := template.Must(base.Clone()).ParseFS(files, "templates/"+name+".html")
		if err != nil {
			return err
		}
		s.pages[name] = t
	}
	return nil
}

func (s *Server) render(w http.ResponseWriter, status int, name string, p page) {
	var b bytes.Buffer
	if err := s.pages[name].ExecuteTemplate(&b, "layout", p); err != nil {
		log.Printf("render %s: %v", name, err)
		http.Error(w, "内部エラー", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	b.WriteTo(w)
}

func (s *Server) message(w http.ResponseWriter, status int, u *store.User, title, body string) {
	s.render(w, status, "message", page{Title: title, User: u, Data: map[string]any{"Body": body}})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	log.Print(err)
	http.Error(w, "内部エラーが起きました。管理者に連絡してください", http.StatusInternalServerError)
}

func osParam(r *http.Request) string {
	switch v := r.URL.Query().Get("os"); v {
	case "mac", "windows", "iphone":
		return v
	}
	return "mac"
}

func (s *Server) install(w http.ResponseWriter, r *http.Request, u *store.User) {
	s.render(w, http.StatusOK, "install", page{Title: "インストール方法", User: u, Nav: "install", Data: map[string]any{"OS": osParam(r)}})
}
