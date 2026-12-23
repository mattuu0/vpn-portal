package setup

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/mattuu0/vpn-portal/internal/config"
	"github.com/mattuu0/vpn-portal/internal/store"
)

type prompt struct {
	tty *os.File
	r   *bufio.Reader
	err error
}

func (p *prompt) ask(question, def string) string {
	if p.err != nil {
		return def
	}
	if def != "" {
		question += " [" + def + "]"
	}
	fmt.Fprint(p.tty, question+": ")
	line, err := p.r.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		p.err = err
	}
	if v := strings.TrimSpace(line); v != "" {
		return v
	}
	return def
}

func (p *prompt) secret(question string) string {
	if p.err != nil {
		return ""
	}
	fmt.Fprint(p.tty, question+"(画面には出ません): ")
	b, err := term.ReadPassword(int(p.tty.Fd()))
	fmt.Fprintln(p.tty)
	p.err = err
	return strings.TrimSpace(string(b))
}

func (p *prompt) yes(question string) bool {
	v := strings.ToLower(p.ask(question+" (y/N)", ""))
	return v == "y" || v == "yes"
}

// Wizard asks on the terminal, even when the installer was piped into a shell.
func Wizard() (*Answers, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("端末がありません。-answers で JSON を渡してください")
	}
	defer tty.Close()
	p := &prompt{tty: tty, r: bufio.NewReader(tty)}
	a := &Answers{}
	c := &a.Config

	fmt.Fprint(tty, "\nvpnportal セットアップ\n\n")
	c.Domain = p.ask("このサーバーのドメイン名(例: vpn.example.com)", "")
	c.VPNRemote = p.ask("VPN の接続先(ドメインか IP)", c.Domain)
	a.AdminEmail = p.ask("管理者のメールアドレス", "")

	fmt.Fprintln(tty, "\n公開用の証明書の取り方:\n  1) 自動(TCP 443 を全世界に開けられる場合)\n  2) Cloudflare の DNS で確認(接続元を国で絞っている場合)\n  3) 手元の証明書ファイルを使う")
	switch p.ask("番号", "1") {
	case "1":
		c.TLSMode = config.TLSAuto
	case "2":
		c.TLSMode = config.TLSDNS
		fmt.Fprintln(tty, "Cloudflare で「ゾーン: DNS: 編集」だけ、対象はこのドメインのゾーンだけのトークンを作ってください。")
		a.CloudflareToken = p.secret("API トークン")
	case "3":
		c.TLSMode = config.TLSFiles
		c.TLSCert = p.ask("証明書(fullchain.pem)の絶対パス", "")
		c.TLSKey = p.ask("秘密鍵(privkey.pem)の絶対パス", "")
	default:
		return nil, errors.New("1、2、3 のどれかを選んでください")
	}
	if c.TLSMode != config.TLSFiles {
		c.ACMEAcceptTOS = p.yes("Let's Encrypt の利用規約(https://letsencrypt.org/repository/)に同意しますか")
	}

	a.AdminLogin = store.LoginPassword
	if p.yes("\nGoogle ログインも使いますか(OAuth クライアントが必要です)") {
		fmt.Fprintf(tty, "Google Cloud の OAuth クライアント(ウェブ)の承認済みリダイレクト URI:\n  https://%s/login/google/callback\n", c.Domain)
		c.Google.ClientID = p.ask("クライアント ID", "")
		a.GoogleSecret = p.secret("クライアント シークレット")
		if p.yes("管理者も Google でログインしますか") {
			a.AdminLogin = store.LoginGoogle
		}
	}
	for _, r := range strings.Split(p.ask("\nVPN に流す宛先(IP か CIDR、カンマ区切り。空なら VPN サーバーのみ)", ""), ",") {
		if r = strings.TrimSpace(r); r != "" {
			c.Routes = append(c.Routes, r)
		}
	}
	if p.err != nil {
		return nil, p.err
	}
	if err := Check(a); err != nil {
		return nil, err
	}
	fmt.Fprintf(tty, "\nドメイン: %s\nVPN の接続先: %s\n管理者: %s(%s)\nVPN に流す宛先: %s\n", c.Domain, c.VPNRemote, a.AdminEmail, a.AdminLogin, strings.Join(c.Routes, ", "))
	fmt.Fprintln(tty, "このサーバーに OpenVPN などを入れ、/etc/openvpn/server/server.conf を書き換えます(今の設定は控えます)。")
	if !p.yes("始めますか") {
		return nil, errors.New("中止しました")
	}
	return a, p.err
}
