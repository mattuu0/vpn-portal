# vpn-portal

OpenVPN を、ブラウザの管理画面から配れるようにする小さなサーバーです(Go)。

- 登録した人だけが、パスワード+認証アプリ、または Google アカウントでログインできる
- 端末ごとに別の鍵と証明書(VPN 用、ログイン用、tls-crypt-v2)を発行し、いつでも無効にできる
- VPN の接続時はブラウザが開き、端末の証明書でログインする
- 画面で Mac / Windows の入れ方、更新方法、消し方を案内する

## インストール

Debian / Ubuntu のサーバーで 1 行です。ドメインは先にサーバーへ向けておいてください。

```sh
curl -fsSL https://github.com/mattuu0/vpn-portal/releases/latest/download/install.sh | sudo sh
```

ウィザードがドメイン、管理者、証明書の取り方などを聞きます。最後に管理者の招待リンクが出ます。
TCP 443 と UDP 1194 は、ご自身でファイアウォールを開けてください(このプログラムは変更しません)。

| 証明書の取り方 | 使える場面 |
|---|---|
| 自動 (TLS-ALPN-01) | TCP 443 を全世界に開けられる |
| Cloudflare DNS (DNS-01) | 接続元を国などで絞っている。「ゾーン: DNS: 編集」を対象ゾーンだけに絞ったトークンを使う |
| 手元のファイル | 別の仕組みで更新している(更新後に `systemctl restart vpnportal`) |

**更新**は同じ 1 行をもう一度実行します。設定は引き継がれます。

## 構成

```
ブラウザ ──TLS 1.3──> vpnportal serve ──unix socket──> vpnportal signer (CA の鍵、ネットワークなし)
                          │  ^
                          v  │ OIDC (端末の証明書)
OpenVPN <──management── openvpn-auth-oauth2
```

VPN の部分は [OpenVPN](https://openvpn.net/) と [openvpn-auth-oauth2](https://github.com/jkroepke/openvpn-auth-oauth2)(バージョンと SHA-256 を固定)を使います。

## セキュリティ

- CA の秘密鍵は、ネットワークを持たない別ユーザーの署名プロセスだけが読める
- 端末の秘密鍵はサーバーに保存しない(発行後 15 分だけメモリーに置く)
- ポータルと VPN は TLS 1.3。VPN は AES-256-GCM / ChaCha20-Poly1305、tls-crypt-v2
- 無効にした端末は CRL に載り、次の接続(接続中でも鍵の再交換まで、通常 1 時間以内)から拒否される
- パスワードは argon2id、TOTP は必須、試行回数を制限
- JavaScript を使わず、厳しい CSP を付ける
- 圧縮は使わない(VORACLE)

限界:

- ポータルが乗っ取られると、署名プロセスに証明書を発行させることはできます(CA の鍵そのものは取り出せません)。
- `.p12` は macOS の互換性のため 3DES / SHA-1 形式です。保護は 80 ビットのランダムなパスワードに依存します。取り込んだら削除してください。

## 通信量

UDP、指定した宛先だけを通すスプリットトンネル、オーバーヘッドの小さい AEAD 暗号、間隔を広げた keepalive を使います。

## 運用

```sh
sudo vpnportal user list
sudo vpnportal user add someone@example.com      # 招待リンクを表示
sudo vpnportal user invite someone@example.com   # パスワードを忘れたとき
```

サーバー証明書(VPN 用、2 年)の作り直し: `sudo rm /etc/openvpn/server/server.crt && sudo vpnportal setup`

アンインストール:

```sh
sudo systemctl disable --now vpnportal vpnportal-signer vpnportal-renew.timer openvpn-auth-oauth2 openvpn-server@server
```

設定を書き換える前の控えは `/var/backups/vpnportal-*` にあります。

## リリース

`main` に入って CI が通ると、パッチ版を上げたリリースが自動で公開されます。
版を上げたいとき(例: v0.2.0)は、そのタグを自分で送ります。

## 開発

```sh
go test ./...                                  # openvpn が必要
test/acme/run.sh                               # 証明書の自動取得(テスト用の認証局)
sudo E2E_DESTRUCTIVE=1 test/e2e/run.sh         # 使い捨ての VM でだけ
```

実機で確認できていないもの: macOS / Windows / iPhone への取り込み、systemd 上での起動、Google ログイン(本物の Google)、Cloudflare の実 API。
