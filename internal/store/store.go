// Package store keeps users, devices and the audit log in one JSON file.
// Every change takes a file lock, so the CLI and the server can share it.
package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	LoginPassword = "password"
	LoginGoogle   = "google"
)

type Device struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	VPNSerial string    `json:"vpn_serial"`
	WebSerial string    `json:"web_serial"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	Revoked   time.Time `json:"revoked,omitzero"`
}

func (d Device) Active() bool { return d.Revoked.IsZero() && time.Now().Before(d.Expires) }

// Passkey is a WebAuthn credential: the second factor of a password account.
type Passkey struct {
	Label      string              `json:"label"`
	Created    time.Time           `json:"created"`
	Used       time.Time           `json:"used,omitzero"`
	Credential webauthn.Credential `json:"credential"`
}

type User struct {
	Name      string    `json:"name"` // certificate common name
	Email     string    `json:"email"`
	Admin     bool      `json:"admin"`
	Disabled  bool      `json:"disabled"`
	Login     string    `json:"login"`
	GoogleSub string    `json:"google_sub,omitempty"`
	PassHash  string    `json:"pass_hash,omitempty"`
	TOTP      string    `json:"totp,omitempty"`      // from 0.1.x, removed once a passkey exists
	TOTPStep  int64     `json:"totp_step,omitempty"` // last accepted step, to stop replay
	Invite    string    `json:"invite,omitempty"`    // SHA-256 of the invite token
	InviteExp time.Time `json:"invite_exp,omitzero"`
	Devices   []Device  `json:"devices,omitempty"`
	Handle    []byte    `json:"handle,omitempty"` // random WebAuthn user handle
	Passkeys  []Passkey `json:"passkeys,omitempty"`
}

type Event struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	IP     string    `json:"ip"`
}

type Data struct {
	Users []*User `json:"users"`
	Audit []Event `json:"audit"`
}

func (d *Data) ByName(name string) *User {
	for _, u := range d.Users {
		if u.Name == name {
			return u
		}
	}
	return nil
}

func (d *Data) ByEmail(email string) *User {
	for _, u := range d.Users {
		if strings.EqualFold(u.Email, email) {
			return u
		}
	}
	return nil
}

func (d *Data) Log(actor, action, target, ip string) {
	d.Audit = append(d.Audit, Event{time.Now().UTC(), actor, action, target, ip})
	if len(d.Audit) > 2000 {
		d.Audit = slices.Clone(d.Audit[len(d.Audit)-2000:])
	}
}

var (
	emailRE  = regexp.MustCompile(`^[^@\s<>"',;]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$`)
	unsafeRE = regexp.MustCompile(`[^a-z0-9._-]+`)
)

// Add creates a user with a unique certificate name derived from the email.
func (d *Data) Add(email, login string, admin bool) (*User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !emailRE.MatchString(email) {
		return nil, errors.New("メールアドレスの形式が正しくありません")
	}
	if login != LoginPassword && login != LoginGoogle {
		return nil, errors.New("ログイン方法を選んでください")
	}
	if d.ByEmail(email) != nil {
		return nil, errors.New("このメールアドレスは登録済みです")
	}
	base := strings.Trim(unsafeRE.ReplaceAllString(strings.SplitN(email, "@", 2)[0], "-"), "._-")
	if base == "" || base == "server" {
		base = "user"
	}
	base = base[:min(len(base), 30)]
	name := base
	for i := 2; d.ByName(name) != nil; i++ {
		name = base + "-" + strconv.Itoa(i)
	}
	u := &User{Name: name, Email: email, Login: login, Admin: admin}
	d.Users = append(d.Users, u)
	return u, nil
}

type Store struct{ dir string }

func New(dir string) *Store { return &Store{dir} }

func (s *Store) read() (*Data, error) {
	d := &Data{}
	b, err := os.ReadFile(filepath.Join(s.dir, "store.json"))
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	return d, json.Unmarshal(b, d)
}

// View returns a private snapshot.
func (s *Store) View() (*Data, error) { return s.read() }

// Update applies fn under an exclusive lock and saves only if fn succeeds.
func (s *Store) Update(fn func(*Data) error) error {
	lock, err := os.OpenFile(filepath.Join(s.dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := s.own(lock.Name()); err != nil {
		return err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	d, err := s.read()
	if err != nil {
		return err
	}
	if err := fn(d); err != nil {
		return err
	}
	b, err := json.MarshalIndent(d, "", " ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "store.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := s.own(tmp); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, "store.json"))
}

// own keeps files owned by the service user when root runs the CLI.
func (s *Store) own(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(s.dir)
	if err != nil {
		return err
	}
	st := fi.Sys().(*syscall.Stat_t)
	return os.Chown(path, int(st.Uid), int(st.Gid))
}
