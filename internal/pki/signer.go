package pki

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

type issueRequest struct {
	Name string `json:"name"`
	Days int    `json:"days"`
}

type revokeRequest struct {
	Serials []string `json:"serials"`
}

// Serve answers the portal on a Unix socket. The API is deliberately small:
// issue one device, or revoke serials. CA keys never leave this process.
func (c *CA) Serve(socket string) error {
	var mu sync.Mutex
	var recent []time.Time
	limited := func() bool {
		mu.Lock()
		defer mu.Unlock()
		for len(recent) > 0 && time.Since(recent[0]) > time.Hour {
			recent = recent[1:]
		}
		if len(recent) >= 30 {
			return true
		}
		recent = append(recent, time.Now())
		return false
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /issue", func(w http.ResponseWriter, r *http.Request) {
		var req issueRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if limited() {
			http.Error(w, "too many certificates in the last hour", http.StatusTooManyRequests)
			return
		}
		b, err := c.Issue(req.Name, req.Days)
		if err != nil {
			log.Printf("issue %q failed: %v", req.Name, err)
			http.Error(w, "issue failed", http.StatusInternalServerError)
			return
		}
		log.Printf("issued name=%s vpn_serial=%s web_serial=%s", req.Name, b.VPNSerial, b.WebSerial)
		json.NewEncoder(w).Encode(b)
	})
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, r *http.Request) {
		var req revokeRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := c.Revoke(req.Serials); err != nil {
			log.Printf("revoke failed: %v", err)
			http.Error(w, "revoke failed", http.StatusInternalServerError)
			return
		}
		log.Printf("revoked serials=%v", req.Serials)
		w.WriteHeader(http.StatusNoContent)
	})
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o660); err != nil {
		return err
	}
	return (&http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}).Serve(l)
}

// Client is the portal's side of the signer socket.
type Client struct{ hc *http.Client }

func NewClient(socket string) *Client {
	return &Client{&http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}
}

func (c *Client) post(path string, in, out any) error {
	r, w := io.Pipe()
	go func() { w.CloseWithError(json.NewEncoder(w).Encode(in)) }()
	res, err := c.hc.Post("http://signer"+path, "application/json", r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 200))
		return fmt.Errorf("signer: %s: %s", res.Status, msg)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

func (c *Client) Issue(name string, days int) (*Bundle, error) {
	b := &Bundle{}
	return b, c.post("/issue", issueRequest{name, days}, b)
}

func (c *Client) Revoke(serials ...string) error {
	return c.post("/revoke", revokeRequest{serials}, nil)
}
