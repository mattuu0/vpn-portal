// vpnportal is a small VPN console: accounts, per-device certificates and the
// browser login for OpenVPN.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mattuu0/vpn-portal/internal/certs"
	"github.com/mattuu0/vpn-portal/internal/config"
	"github.com/mattuu0/vpn-portal/internal/pki"
	"github.com/mattuu0/vpn-portal/internal/setup"
	"github.com/mattuu0/vpn-portal/internal/store"
	"github.com/mattuu0/vpn-portal/internal/web"
)

var version = "dev"

var errUsage = errors.New("使い方: vpnportal user list | add EMAIL | invite EMAIL")

const usage = `使い方: vpnportal <コマンド>

  setup              対話式のセットアップ(更新にも使います)
  user list          ユーザーの一覧
  user add EMAIL     ユーザーを追加(-admin で管理者)
  user invite EMAIL  招待リンクを作り直す(端末をなくしたとき・パスワードを忘れたとき)
  version            バージョン
  serve / signer / renew   サービス用(systemd が実行します)
`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{"serve": serve, "signer": signer, "renew": renew, "setup": runSetup, "user": users,
		"version": func([]string) error { fmt.Println(version); return nil }}
	cmd, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Print(usage)
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		log.Fatal(err)
	}
}

func flags(name string, args []string, define func(*flag.FlagSet)) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ExitOnError)
	if define != nil {
		define(f)
	}
	f.Parse(args)
	return f
}

func serve(args []string) error {
	var path string
	flags("serve", args, func(f *flag.FlagSet) { f.StringVar(&path, "config", config.DefaultPath, "config file") })
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	srv, err := web.New(cfg, store.New(cfg.StateDir), pki.NewClient(cfg.SignerSocket))
	if err != nil {
		return err
	}
	var get func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	var protos []string
	switch cfg.TLSMode {
	case config.TLSAuto:
		get, protos = certs.Auto(cfg)
	case config.TLSDNS:
		get = web.FileCertificate(certs.Paths(cfg))
	default:
		crt, key := cfg.TLSCert, cfg.TLSKey
		if d := os.Getenv("CREDENTIALS_DIRECTORY"); d != "" {
			crt, key = filepath.Join(d, "tls.crt"), filepath.Join(d, "tls.key")
		}
		get = web.FileCertificate(crt, key)
	}
	tc, err := srv.TLSConfig(get)
	if err != nil {
		return err
	}
	tc.NextProtos = append(tc.NextProtos, protos...)
	h, err := srv.Handler()
	if err != nil {
		return err
	}
	log.Printf("vpnportal %s listening on %s for %s", version, cfg.Listen, cfg.Domain)
	return (&http.Server{Addr: cfg.Listen, Handler: h, TLSConfig: tc, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second}).ListenAndServeTLS("", "")
}

func signer(args []string) error {
	var state, public, socket, out string
	var init bool
	flags("signer", args, func(f *flag.FlagSet) {
		f.StringVar(&state, "state", "/var/lib/vpnportal-signer", "private directory for CA keys")
		f.StringVar(&public, "public", "/var/lib/vpnportal-pub", "directory for CA certificates and CRL")
		f.StringVar(&socket, "socket", "/run/vpnportal-signer/signer.sock", "unix socket")
		f.BoolVar(&init, "init", false, "create the CAs and server certificate, then exit")
		f.StringVar(&out, "server-out", "", "with -init: where to put the OpenVPN server files")
	})
	ca, err := pki.Open(state, public)
	if err != nil {
		return err
	}
	if !init {
		return ca.Serve(socket)
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	crt, key, err := ca.Server(730)
	if err != nil {
		return err
	}
	tc, err := os.ReadFile(filepath.Join(state, "tls-crypt-v2.key"))
	if err != nil {
		return err
	}
	for name, b := range map[string][]byte{"server.crt": crt, "server.key": key, "tls-crypt-v2.key": tc} {
		if err := os.WriteFile(filepath.Join(out, name), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func renew(args []string) error {
	var path string
	var wait bool
	flags("renew", args, func(f *flag.FlagSet) {
		f.StringVar(&path, "config", config.DefaultPath, "config file")
		f.BoolVar(&wait, "wait-dns", true, "wait for the TXT record to be visible")
	})
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	return certs.RenewDNS(ctx, cfg, wait)
}

func runSetup(args []string) error {
	var answers string
	var o setup.Options
	flags("setup", args, func(f *flag.FlagSet) {
		f.StringVar(&answers, "answers", "", "JSON answers instead of the wizard")
		f.BoolVar(&o.NoSystemd, "no-systemd", false, "write files but do not start services")
	})
	o.Out = os.Stdout
	a := &setup.Answers{}
	saved, loadErr := config.Load(config.DefaultPath)
	switch {
	case answers != "":
		b, err := os.ReadFile(answers)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, a); err != nil {
			return err
		}
	case loadErr == nil: // update: keep the settings, refresh files and restart
		log.Printf("%s の設定のまま更新します(作り直すときはこのファイルを消してください)", config.DefaultPath)
		d, err := store.New(saved.StateDir).View()
		if err != nil {
			return err
		}
		a.Config = *saved
		for _, u := range d.Users {
			if u.Admin {
				a.AdminEmail, a.AdminLogin = u.Email, u.Login
				break
			}
		}
	case !errors.Is(loadErr, os.ErrNotExist):
		return loadErr
	default:
		var err error
		if a, err = setup.Wizard(); err != nil {
			return err
		}
	}
	return setup.Apply(a, o)
}

func users(args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	var path string
	var admin bool
	f := flags("user "+args[0], args[1:], func(f *flag.FlagSet) {
		f.StringVar(&path, "config", config.DefaultPath, "config file")
		f.BoolVar(&admin, "admin", false, "make the new user an administrator")
	})
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	st := store.New(cfg.StateDir)
	switch args[0] {
	case "list":
		d, err := st.View()
		if err != nil {
			return err
		}
		for _, u := range d.Users {
			fmt.Printf("%s\t%s\tadmin=%t\tdisabled=%t\n", u.Email, u.Name, u.Admin, u.Disabled)
		}
		return nil
	case "add", "invite":
		email := f.Arg(0)
		var link string
		err := st.Update(func(d *store.Data) error {
			u := d.ByEmail(email)
			if args[0] == "add" {
				if u, err = d.Add(email, store.LoginPassword, admin); err != nil {
					return err
				}
			}
			if u == nil || u.Login != store.LoginPassword {
				return errors.New("パスワードのユーザーが見つかりません")
			}
			web.Reset(u) // the recovery path when a passkey is lost
			link = cfg.Issuer() + "/invite/" + web.Invite(u)
			d.Log("cli", "招待リンクを発行", u.Email, "")
			return nil
		})
		if err != nil {
			return err
		}
		fmt.Println(link)
		return nil
	}
	return errUsage
}
