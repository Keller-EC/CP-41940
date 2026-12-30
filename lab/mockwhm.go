// mockwhm is a behavioural emulation of the cPanel/WHM login and session
// handling used by the CVE-2026-41940 Docker lab.
//
// MODE=vuln     a crafted Authorization header merges the attacker's fields
//               (expired=1 / root markers) into the pre-auth session, yielding
//               a /cpsess########## token and a root WHM session.
// MODE=patched  the same crafted Authorization header is rejected with 401.
//
// The mock keeps the same endpoints and response shapes the PoC relies on:
// /login, /cpsess##########/, /json-api/version, /json-api/cpanel (Exec).
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	mode   = envOr("MODE", "vuln")
	listen = envOr("LISTEN", ":2087")

	reToken = regexp.MustCompile(`^/(cpsess\d{10})`)
	mu      sync.Mutex
	byBase  = map[string]*session{}
	byToken = map[string]*session{}
)

type session struct {
	base    string
	sig     string
	expired bool
	root    bool
	token   string
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", handle)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		io.WriteString(w, "ok\n")
	})
	fmt.Printf("mockwhm mode=%s listen=%s\n", mode, listen)
	if err := http.ListenAndServe(listen, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func mint() *session {
	s := &session{base: "cp" + randHex(10), sig: randHex(8)}
	byBase[s.base] = s
	return s
}

// sessionFromCookie reads whostmgrsession/cpsession, url-decodes it and cuts
// the base at the first comma.
func sessionFromCookie(r *http.Request) *session {
	for _, name := range []string{"whostmgrsession", "cpsession", "WHMcpSession"} {
		c, err := r.Cookie(name)
		if err != nil {
			continue
		}
		v := c.Value
		if d, derr := urlPathUnescape(v); derr == nil {
			v = d
		}
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = v[:i]
		}
		if s, ok := byBase[v]; ok {
			return s
		}
	}
	return nil
}

func urlPathUnescape(s string) (string, error) {
	// only %XX sequences used by the PoC; path unescape proper
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String(), nil
}

func basicPayload(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(h), "basic ") {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[6:]))
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func stripPrefix(path string) (string, string) {
	for _, p := range []string{"/___proxy_subdomain_whm", "/___proxy_subdomain_cpanel"} {
		if strings.HasPrefix(path, p) {
			rest := strings.TrimPrefix(path, p)
			if rest == "" {
				rest = "/"
			}
			return p, rest
		}
	}
	return "", path
}

func newToken() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	var n uint64
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	return fmt.Sprintf("cpsess%010d", 1000000000+n%9000000000)
}

func handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "cpsrvd/11.134.0.10")
	w.Header().Set("X-Cpanel-Version", "11.134.0.10")
	prefix, rest := stripPrefix(r.URL.Path)

	mu.Lock()
	defer mu.Unlock()

	// /openid_connect/cpanelid: canonical-host discovery probe, no redirect.
	if strings.HasPrefix(rest, "/openid_connect/") {
		http.NotFound(w, r)
		return
	}

	// Token-scoped WebUI / API routes.
	if m := reToken.FindStringSubmatch(rest); m != nil {
		s := byToken[m[1]]
		if s == nil {
			http.Error(w, "session expired", http.StatusUnauthorized)
			return
		}
		sub := rest[len(m[0]):]
		if sub == "" {
			sub = "/"
		}
		serveToken(w, r, s, sub)
		return
	}

	// Login endpoints: always mint a pre-auth session cookie.
	if rest == "/login" || rest == "/login/" || strings.Contains(rest, "login.cgi") {
		s := sessionFromCookie(r)
		if s == nil {
			s = mint()
			// raw header: cPanel emits the cookie value unquoted
			w.Header().Add("Set-Cookie", "whostmgrsession="+s.base+","+s.sig+"; Path=/")
		}
		if r.Method == http.MethodPost {
			r.ParseForm()
			if r.Form.Get("pass") != "" && r.Form.Get("user") != "" {
				// wrong credentials: stay pre-auth, 200 with login form
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				io.WriteString(w, "<html><body>login failed</body></html>")
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<html><body>cPanel WHM login</body></html>")
		return
	}

	if payload, ok := basicPayload(r); ok {
		s := sessionFromCookie(r)
		if s == nil {
			http.Error(w, "no session cookie", http.StatusUnauthorized)
			return
		}
		if mode == "patched" {
			// fixed session parser: the crafted fields never reach the session
			http.Error(w, "invalid login", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.IndexByte(payload, 0xff) >= 0 && strings.Contains(payload, "expired=1"):
			// check primitive: expired=1 is merged into the pre-auth session
			s.expired = true
			s.token = newToken()
			byToken[s.token] = s
			w.Header().Set("Location", prefix+"/"+s.token+"/")
			w.WriteHeader(http.StatusFound)
			return
		case strings.Contains(payload, "hasroot=1"):
			// exploit primitive: root markers merged into the session
			s.root = true
			s.expired = false
			s.token = newToken()
			byToken[s.token] = s
			w.Header().Set("Location", prefix+"/"+s.token+"/")
			w.WriteHeader(http.StatusFound)
			return
		}
	}

	// Propagate paths used after the token is issued.
	switch rest {
	case "/", "":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<html><body>WHM</body></html>")
		return
	}
	if strings.HasPrefix(rest, "/scripts2/") || strings.HasPrefix(rest, "/scripts/") ||
		rest == "/whm/index.cgi" || rest == "/json-api/cpanel" {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, rest+" ok")
		return
	}
	http.NotFound(w, r)
}

func serveToken(w http.ResponseWriter, r *http.Request, s *session, sub string) {
	if s.root {
		switch {
		case sub == "/json-api/version":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"version":"11.134.0.10"}`)
			return
		case strings.HasPrefix(sub, "/json-api/listaccts"):
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"acct":[{"user":"root","domain":"lab.local"}]}`)
			return
		case strings.HasPrefix(sub, "/json-api/applist"):
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"app":[{"name":"cpanel"}]}`)
			return
		case strings.HasPrefix(sub, "/json-api/cpanel"):
			runExec(w, r)
			return
		case strings.HasPrefix(sub, "/execute/Exec/exec"):
			runExec(w, r)
			return
		case strings.HasPrefix(sub, "/json-api/rawexec"):
			runExec(w, r)
			return
		case strings.HasPrefix(sub, "/json-api/scripts/run_script"):
			runExec(w, r)
			return
		case strings.HasPrefix(sub, "/scripts2/listaccts"):
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "listaccts\n")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<html><body>WHM root session</body></html>")
		return
	}
	if s.expired {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<html><body>msg_code:[expired_session]</body></html>")
		return
	}
	http.Error(w, "session not authenticated", http.StatusUnauthorized)
}

func runExec(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cmd := q.Get("command")
	if cmd == "" {
		cmd = q.Get("cmd")
	}
	if cmd == "" {
		// cPanel api3 style: command may be in the form body
		_ = r.ParseForm()
		cmd = r.Form.Get("command")
	}
	if cmd == "" {
		http.Error(w, "missing command", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sh", "-c", cmd).CombinedOutput()
	if err != nil && len(out) == 0 {
		out = []byte(err.Error())
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"data": string(out)})
}
