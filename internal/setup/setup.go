// Package setup is the installation wizard for Debian and Ubuntu servers.
package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mattuu0/vpn-portal/internal/auth"
	"github.com/mattuu0/vpn-portal/internal/config"
	"github.com/mattuu0/vpn-portal/internal/store"
	"github.com/mattuu0/vpn-portal/internal/web"
)

// openvpn-auth-oauth2 is pinned by version and SHA-256.
const authVersion = "2.4.2"

var authSHA256 = map[string]string{
	"amd64": "5a9bc858edfca540a2895e30c06b2a214f212b65a9a5edc0f14271feb04c2cd6",
	"arm64": "9d87a5d001e53dd2025a81e9fb67002636c60641ccba201c892a5f8b4e772bc2",
}

// Answers is everything the wizard asks. It can also be given as JSON.
type Answers struct {
	Config          config.Config `json:"config"`
	AdminEmail      string        `json:"admin_email"`
	AdminLogin      string        `json:"admin_login"`
	CloudflareToken string        `json:"cloudflare_token,omitempty"`
	GoogleSecret    string        `json:"google_secret,omitempty"`
}

type Options struct {
	NoSystemd bool // containers and tests
	Out       io.Writer
}

type installer struct{ o Options }

func (i *installer) say(format string, a ...any) { fmt.Fprintf(i.o.Out, format+"\n", a...) }

func (i *installer) run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, out)
	}
	return nil
}

func (i *installer) systemctl(args ...string) error {
	if i.o.NoSystemd {
		i.say("  (skip) systemctl %s", strings.Join(args, " "))
		return nil
	}
	return i.run("systemctl", args...)
}

func ids(owner, group string) (int, int, error) {
	u, err := user.Lookup(owner)
	if err != nil {
		return 0, 0, err
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return 0, 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(g.Gid)
	return uid, gid, nil
}

func own(path, owner, group string, mode os.FileMode) error {
	uid, gid, err := ids(owner, group)
	if err != nil {
		return err
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func dir(path, owner, group string, mode os.FileMode) error {
	if err := os.MkdirAll(path, 0o755); err != nil {
		return err
	}
	return own(path, owner, group, mode)
}

func write(path string, content []byte, owner, group string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return err
	}
	return own(path, owner, group, mode)
}

func secretOnce(path, group string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	// 32 characters: openvpn-auth-oauth2 wants 16, 24 or 32 for its HTTP secret.
	return write(path, []byte(auth.Token()[:32]), "root", group, 0o640)
}

func (i *installer) installAuth() error {
	if _, err := os.Stat("/usr/bin/openvpn-auth-oauth2"); err == nil {
		i.say("  openvpn-auth-oauth2 は導入済みです")
		return nil
	}
	want, ok := authSHA256[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("unsupported architecture %s", runtime.GOARCH)
	}
	name := fmt.Sprintf("openvpn-auth-oauth2_%s_linux_%s.deb", authVersion, runtime.GOARCH)
	res, err := (&http.Client{Timeout: 5 * time.Minute}).Get("https://github.com/jkroepke/openvpn-auth-oauth2/releases/download/v" + authVersion + "/" + name)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("download %s: %s", name, res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 100<<20))
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
		return errors.New("openvpn-auth-oauth2 のチェックサムが一致しません")
	}
	tmp, err := os.MkdirTemp("", "vpnportal-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	p := filepath.Join(tmp, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		return err
	}
	return i.run("dpkg", "-i", p)
}

func (i *installer) accounts() error {
	for _, g := range []string{"vpnportal", "vpnsign", "openvpn-auth-oauth2"} {
		if _, err := user.LookupGroup(g); err != nil {
			if err := i.run("groupadd", "--system", g); err != nil {
				return err
			}
		}
	}
	// Only the portal may talk to the signer: its socket belongs to vpnsign.
	for name, group := range map[string]string{"vpnportal": "vpnportal", "vpnsigner": "vpnsign", "vpnacme": "vpnportal"} {
		if _, err := user.Lookup(name); err == nil {
			continue
		}
		if err := i.run("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--gid", group, name); err != nil {
			return err
		}
	}
	return i.run("usermod", "-a", "-G", "vpnsign", "vpnportal")
}

func installSelf() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self == binPath {
		return nil
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if err := os.WriteFile(binPath+".new", b, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(binPath+".new", 0o755); err != nil {
		return err
	}
	return os.Rename(binPath+".new", binPath)
}

// Check looks for problems before anything on the server is touched.
func Check(a *Answers) error {
	c := &a.Config
	c.Defaults()
	if err := c.Validate(); err != nil {
		return err
	}
	for _, r := range c.Routes {
		if _, err := ParseRoute(r); err != nil {
			return err
		}
	}
	if c.TLSMode == config.TLSDNS && a.CloudflareToken == "" {
		if _, err := os.Stat(c.CloudflareTokenFile); err != nil {
			return errors.New("API トークンが必要です(Cloudflare)")
		}
	}
	if c.TLSMode == config.TLSFiles {
		for _, p := range []string{c.TLSCert, c.TLSKey} {
			if !filepath.IsAbs(p) || strings.ContainsAny(p, "\n:") {
				return fmt.Errorf("証明書は絶対パスで指定してください: %q", p)
			}
			if _, err := os.Stat(p); err != nil {
				return err
			}
		}
	}
	if _, err := netip.ParseAddr(c.Domain); err == nil && a.AdminLogin == store.LoginPassword {
		return errors.New("パスキーを使うには、IP アドレスではなくドメイン名が必要です")
	}
	probe := store.Data{}
	if _, err := probe.Add(a.AdminEmail, a.AdminLogin, true); err != nil {
		return err
	}
	if a.AdminLogin == store.LoginGoogle && c.Google.ClientID == "" {
		return errors.New("管理者を Google ログインにするには OAuth クライアント ID が必要です")
	}
	return nil
}

// Apply installs or updates the server. It is safe to run again.
func Apply(a *Answers, o Options) error {
	i := &installer{o}
	if os.Geteuid() != 0 {
		return errors.New("root で実行してください(sudo)")
	}
	c := &a.Config
	if c.TLSMode == config.TLSDNS && c.CloudflareTokenFile == "" {
		c.CloudflareTokenFile = configDir + "/cloudflare-token"
	}
	if c.Google.ClientID != "" && c.Google.ClientSecretFile == "" {
		c.Google.ClientSecretFile = configDir + "/google-client-secret"
	}
	if err := Check(a); err != nil {
		return err
	}

	// On a first install, do not fight another service for the web port.
	if !exists(config.DefaultPath) {
		l, err := net.Listen("tcp", c.Listen)
		if err != nil {
			return fmt.Errorf("%s を使っているサービスがあります。止めてから実行してください: %w", c.Listen, err)
		}
		l.Close()
	}

	i.say("[1/6] パッケージを入れます")
	if _, err := exec.LookPath("openvpn"); err != nil {
		if err := i.run("apt-get", "update"); err != nil {
			return err
		}
		if err := i.run("apt-get", "install", "-y", "--no-install-recommends", "openvpn", "ca-certificates"); err != nil {
			return err
		}
	}
	if err := i.installAuth(); err != nil {
		return err
	}

	i.say("[2/6] 専用ユーザーとフォルダーを作ります")
	if err := i.accounts(); err != nil {
		return err
	}
	if err := installSelf(); err != nil {
		return err
	}
	acmeOwner := "vpnacme"
	for _, d := range []struct {
		path, owner, group string
		mode               os.FileMode
	}{
		{configDir, "root", "vpnportal", 0o750},
		{c.StateDir, "vpnportal", "vpnportal", 0o700},
		{signerDir, "vpnsigner", "vpnsign", 0o700},
		{c.PublicDir, "vpnsigner", "vpnsign", 0o755},
		{c.ACMEData, acmeOwner, "vpnportal", 0o750},
		{ovpnDir, "root", "root", 0o755},
		{authDir, "root", "openvpn-auth-oauth2", 0o750},
	} {
		if err := dir(d.path, d.owner, d.group, d.mode); err != nil {
			return err
		}
	}

	i.say("[3/6] 証明書の認証局とサーバー証明書を作ります")
	backup := "/var/backups/vpnportal-" + time.Now().Format("20060102-150405")
	if _, err := os.Stat(ovpnDir + "/server.conf"); err == nil {
		if err := os.MkdirAll(backup, 0o700); err != nil {
			return err
		}
		if err := i.run("cp", "-a", ovpnDir, authDir, backup); err != nil {
			return err
		}
		i.say("  今の設定を %s に控えました", backup)
	}
	if !exists(signerDir+"/ca.key") || !exists(ovpnDir+"/server.crt") || !exists(ovpnDir+"/tls-crypt-v2.key") {
		staging := signerDir + "/server-out"
		if err := i.run("runuser", "-u", "vpnsigner", "--", binPath, "signer", "-init", "-state", signerDir, "-public", c.PublicDir, "-server-out", staging); err != nil {
			return err
		}
		for name, mode := range map[string]os.FileMode{"server.crt": 0o644, "server.key": 0o600, "tls-crypt-v2.key": 0o600} {
			b, err := os.ReadFile(filepath.Join(staging, name))
			if err != nil {
				return err
			}
			if err := write(filepath.Join(ovpnDir, name), b, "root", "root", mode); err != nil {
				return err
			}
		}
		if err := os.RemoveAll(staging); err != nil {
			return err
		}
	}

	i.say("[4/6] 設定を書きます")
	conf, err := ServerConf(c)
	if err != nil {
		return err
	}
	if err := write(ovpnDir+"/server.conf", []byte(conf), "root", "root", 0o644); err != nil {
		return err
	}
	if err := secretOnce(ovpnDir+"/management-password.txt", "root"); err != nil {
		return err
	}
	if err := os.Chmod(ovpnDir+"/management-password.txt", 0o600); err != nil {
		return err
	}
	mp, err := os.ReadFile(ovpnDir + "/management-password.txt")
	if err != nil {
		return err
	}
	if err := write(authDir+"/management-password.txt", mp, "root", "openvpn-auth-oauth2", 0o640); err != nil {
		return err
	}
	if err := secretOnce(c.OIDCSecretFile, "vpnportal"); err != nil {
		return err
	}
	cs, err := os.ReadFile(c.OIDCSecretFile)
	if err != nil {
		return err
	}
	if err := write(authDir+"/client-secret", cs, "root", "openvpn-auth-oauth2", 0o640); err != nil {
		return err
	}
	if err := secretOnce(authDir+"/http-secret", "openvpn-auth-oauth2"); err != nil {
		return err
	}
	if err := write(authDir+"/result.gohtml", resultPage, "root", "openvpn-auth-oauth2", 0o640); err != nil {
		return err
	}
	if err := write(authDir+"/config.yaml", []byte(AuthConfig(c)), "root", "openvpn-auth-oauth2", 0o640); err != nil {
		return err
	}
	// The package's sysconfig file would override config.yaml.
	if err := disableOverrides("/etc/sysconfig/openvpn-auth-oauth2"); err != nil {
		return err
	}
	if a.GoogleSecret != "" {
		if err := write(c.Google.ClientSecretFile, []byte(a.GoogleSecret), "root", "vpnportal", 0o640); err != nil {
			return err
		}
	}
	if a.CloudflareToken != "" {
		if err := write(c.CloudflareTokenFile, []byte(a.CloudflareToken), "vpnacme", "vpnportal", 0o400); err != nil {
			return err
		}
	}
	cj, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := write(config.DefaultPath, cj, "root", "vpnportal", 0o640); err != nil {
		return err
	}
	units := Units(c)
	for name, content := range units {
		if err := write("/etc/systemd/system/"+name, []byte(content), "root", "root", 0o644); err != nil {
			return err
		}
	}

	i.say("[5/6] 管理者を登録します")
	invite := ""
	st := store.New(c.StateDir)
	err = st.Update(func(d *store.Data) error {
		if slices.ContainsFunc(d.Users, func(u *store.User) bool { return u.Admin }) {
			return nil
		}
		u, err := d.Add(a.AdminEmail, a.AdminLogin, true)
		if err != nil {
			return err
		}
		if u.Login == store.LoginPassword {
			invite = c.Issuer() + "/invite/" + web.Invite(u)
		}
		d.Log("setup", "管理者を登録", u.Email, "")
		return nil
	})
	if err != nil {
		return err
	}

	i.say("[6/6] サービスを起動します")
	if err := i.systemctl("daemon-reload"); err != nil {
		return err
	}
	if c.TLSMode == config.TLSDNS {
		i.say("  証明書を取得します(DNS の反映に数分かかることがあります)")
		if err := i.run("runuser", "-u", "vpnacme", "--", binPath, "renew"); err != nil {
			return err
		}
		if err := i.systemctl("enable", "--now", "vpnportal-renew.timer"); err != nil {
			return err
		}
	}
	services := []string{"vpnportal-signer", "vpnportal", "openvpn-server@server", "openvpn-auth-oauth2"}
	if err := i.systemctl(append([]string{"enable"}, services...)...); err != nil {
		return err
	}
	for _, s := range services {
		if err := i.systemctl("restart", s); err != nil {
			return err
		}
	}

	i.say("\n完了しました。")
	if invite != "" {
		i.say("管理者の招待リンク(48 時間、1 回だけ):\n  %s", invite)
	} else {
		i.say("ログイン: %s", c.Issuer())
	}
	i.say("\nファイアウォール(クラウド側も)で開けるもの:\n  TCP 443(ポータルとログイン)\n  UDP %d(VPN)", c.VPNPort)
	if c.TLSMode == config.TLSAuto {
		i.say("  自動の証明書取得には、TCP 443 を全世界から開ける必要があります")
	}
	if ips, err := net.LookupHost(c.Domain); err != nil {
		i.say("注意: %s がまだ名前解決できません", c.Domain)
	} else {
		i.say("%s の現在の向き先: %s", c.Domain, strings.Join(ips, ", "))
	}
	return nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func disableOverrides(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	for n, l := range lines {
		if strings.HasPrefix(l, "OPENVPN_AUTH_OAUTH2_") || strings.HasPrefix(l, "CONFIG_") {
			if !strings.HasPrefix(l, "OPENVPN_AUTH_OAUTH2_CONFIG_FILE=") {
				lines[n] = "#" + l
			}
		}
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644)
}
