package web

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/mattuu0/vpn-portal/internal/auth"
	"github.com/mattuu0/vpn-portal/internal/pki"
	"github.com/mattuu0/vpn-portal/internal/store"
)

const downloadWindow = 15 * time.Minute

// download holds the only copy of a device's private keys, in memory.
type download struct {
	user     string
	ovpn     []byte
	p12      []byte
	password string
	exp      time.Time
}

// fileName turns a label like "VPN (taro)" into "VPN-taro", safe to type.
func fileName(label string) string {
	var b strings.Builder
	dash := false
	for _, r := range label {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		} else {
			dash = true
		}
	}
	if n := strings.Trim(b.String(), "."); n != "" {
		return n
	}
	return "vpn"
}

func cleanLabel(label, fallback string) string {
	label = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '"' || r == '\\' {
			return -1
		}
		return r
	}, label))
	if label == "" {
		return fallback
	}
	if utf8.RuneCountInString(label) > 40 {
		label = string([]rune(label)[:40])
	}
	return label
}

func parsePEM(s string) ([]byte, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return nil, errors.New("invalid PEM from signer")
	}
	return b.Bytes, nil
}

// bundle packages the login certificate as a PKCS#12 file. The older 3DES
// encoding is used because macOS Keychain does not reliably read newer ones;
// its protection is the 80-bit random password.
func bundle(b *pki.Bundle, password string) (p12 []byte, sha string, err error) {
	der, err := parsePEM(b.WebCert)
	if err != nil {
		return nil, "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", err
	}
	kd, err := parsePEM(b.WebKey)
	if err != nil {
		return nil, "", err
	}
	key, err := x509.ParsePKCS8PrivateKey(kd)
	if err != nil {
		return nil, "", err
	}
	sum := sha1.Sum(der) // only to name the certificate in the removal command
	p12, err = pkcs12.LegacyDES.Encode(key, cert, nil, password)
	return p12, strings.ToUpper(hex.EncodeToString(sum[:])), err
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request, u *store.User) {
	s.render(w, http.StatusOK, "devices", page{Title: "自分の端末", User: u, Nav: "devices",
		Data: map[string]any{"Default": "VPN (" + u.Name + ")", "Max": s.cfg.MaxDevices}})
}

func (s *Server) deviceAdd(w http.ResponseWriter, r *http.Request, u *store.User) {
	active := 0
	for _, d := range u.Devices {
		if d.Active() {
			active++
		}
	}
	if active >= s.cfg.MaxDevices {
		s.message(w, http.StatusConflict, u, "端末が上限です", "使わない端末を無効にしてから追加してください。")
		return
	}
	label := cleanLabel(r.PostFormValue("label"), "VPN ("+u.Name+")")
	b, err := s.signer.Issue(u.Name, s.cfg.DeviceDays)
	if err != nil {
		s.fail(w, err)
		return
	}
	password := auth.ReadablePassword()
	p12, sha, err := bundle(b, password)
	if err != nil {
		s.fail(w, err)
		return
	}
	id := auth.Token()[:16]
	err = s.store.Update(func(d *store.Data) error {
		cur := d.ByName(u.Name)
		if cur == nil || cur.Disabled {
			return errors.New("account is no longer active")
		}
		cur.Devices = append(cur.Devices, store.Device{ID: id, Label: label, VPNSerial: b.VPNSerial, WebSerial: b.WebSerial,
			WebSHA1: sha, Created: time.Now().UTC(), Expires: b.NotAfter})
		d.Log(u.Name, "端末を追加", label, clientIP(r))
		return nil
	})
	if err != nil {
		if rerr := s.signer.Revoke(b.VPNSerial, b.WebSerial); rerr != nil {
			log.Print(rerr)
		}
		s.fail(w, err)
		return
	}
	ovpn := pki.ClientConfig(b, s.cfg.VPNRemote, s.cfg.VPNPort)
	ovpn = fmt.Sprintf("# %s\nsetenv FRIENDLY_NAME %q\n%s", label, label, ovpn)
	s.mu.Lock()
	for k, v := range s.pending {
		if time.Now().After(v.exp) {
			delete(s.pending, k)
		}
	}
	s.pending[id] = &download{u.Name, []byte(ovpn), p12, password, time.Now().Add(downloadWindow)}
	s.mu.Unlock()
	http.Redirect(w, r, "/devices/"+id, http.StatusSeeOther)
}

func find(u *store.User, id string) *store.Device {
	for i := range u.Devices {
		if u.Devices[i].ID == id {
			return &u.Devices[i]
		}
	}
	return nil
}

func (s *Server) download(id, user string) *download {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.pending[id]
	if d == nil || d.user != user || time.Now().After(d.exp) {
		return nil
	}
	return d
}

func (s *Server) deviceShow(w http.ResponseWriter, r *http.Request, u *store.User) {
	d := find(u, r.PathValue("id"))
	if d == nil {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{"Device": d, "File": fileName(d.Label), "OS": osParam(r)}
	if dl := s.download(d.ID, u.Name); dl != nil && d.Active() {
		data["Password"], data["Ready"] = dl.password, true
	}
	s.render(w, http.StatusOK, "device", page{Title: d.Label, User: u, Nav: "devices", Data: data})
}

func (s *Server) deviceFile(w http.ResponseWriter, r *http.Request, u *store.User) {
	d := find(u, r.PathValue("id"))
	var dl *download
	if d != nil && d.Active() {
		dl = s.download(d.ID, u.Name)
	}
	if dl == nil {
		s.message(w, http.StatusGone, u, "ダウンロードの期限が切れました", "秘密鍵は保存していません。端末をもう一度追加してください。")
		return
	}
	var body []byte
	var ext, kind string
	switch r.PathValue("file") {
	case "profile.ovpn":
		body, ext, kind = dl.ovpn, ".ovpn", "application/x-openvpn-profile"
	case "certificate.p12":
		body, ext, kind = dl.p12, ".p12", "application/x-pkcs12"
	default:
		http.NotFound(w, r)
		return
	}
	name := fileName(d.Label) + ext
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", `attachment; filename="vpn`+ext+`"; filename*=UTF-8''`+url.PathEscape(name))
	w.Write(body)
}

func (s *Server) deviceRename(w http.ResponseWriter, r *http.Request, u *store.User) {
	id := r.PathValue("id")
	err := s.store.Update(func(data *store.Data) error {
		d := find(data.ByName(u.Name), id)
		if d == nil {
			return errors.New("no such device")
		}
		d.Label = cleanLabel(r.PostFormValue("label"), d.Label)
		return nil
	})
	if err != nil {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/devices/"+url.PathEscape(id), http.StatusSeeOther)
}

// revoke puts the devices' certificates on the CRL, then marks them.
func (s *Server) revoke(actor, ip, name string, ids ...string) error {
	data, err := s.store.View()
	if err != nil {
		return err
	}
	u := data.ByName(name)
	if u == nil {
		return errors.New("no such user")
	}
	var serials []string
	for _, id := range ids {
		if d := find(u, id); d != nil && d.Revoked.IsZero() {
			serials = append(serials, d.VPNSerial, d.WebSerial)
		}
	}
	if len(serials) == 0 {
		return nil
	}
	if err := s.signer.Revoke(serials...); err != nil {
		return err
	}
	return s.store.Update(func(data *store.Data) error {
		u := data.ByName(name)
		if u == nil {
			return nil
		}
		for _, id := range ids {
			if d := find(u, id); d != nil && d.Revoked.IsZero() {
				d.Revoked = time.Now().UTC()
				data.Log(actor, "端末を無効化", name+" / "+d.Label, ip)
			}
		}
		return nil
	})
}

func (s *Server) deviceRevoke(w http.ResponseWriter, r *http.Request, u *store.User) {
	d := find(u, r.PathValue("id"))
	if d == nil {
		http.NotFound(w, r)
		return
	}
	if err := s.revoke(u.Name, clientIP(r), u.Name, d.ID); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/devices", http.StatusSeeOther)
}
