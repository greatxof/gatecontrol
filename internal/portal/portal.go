package portal

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"gatecontrol/internal/config"
	"gatecontrol/internal/driver"
	"gatecontrol/internal/security"
	"golang.org/x/crypto/bcrypt"
)

type Server struct {
	mgr    *config.Manager
	drv    driver.SystemDriver
	warden *security.BruteforceWarden
	mu     sync.RWMutex
	onEvent func(action, severity, srcIP, username, message string)
}

func NewServer(mgr *config.Manager, drv driver.SystemDriver, warden *security.BruteforceWarden) *Server {
	return &Server{
		mgr:    mgr,
		drv:    drv,
		warden: warden,
	}
}

// SetEventSink registers a callback for portal authentication events.
func (s *Server) SetEventSink(fn func(action, severity, srcIP, username, message string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onEvent = fn
}

func (s *Server) emitEvent(action, severity, srcIP, username, message string) {
	s.mu.RLock()
	fn := s.onEvent
	s.mu.RUnlock()
	if fn != nil {
		fn(action, severity, srcIP, username, message)
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// OS Captive Portal probes
	mux.HandleFunc("/hotspot-detect.html", s.handleProbe("apple"))
	mux.HandleFunc("/library/test/success.html", s.handleProbe("apple"))
	mux.HandleFunc("/generate_204", s.handleProbe("android"))
	mux.HandleFunc("/gen_204", s.handleProbe("android"))
	mux.HandleFunc("/connecttest.txt", s.handleProbe("windows_connect"))
	mux.HandleFunc("/ncsi.txt", s.handleProbe("windows_ncsi"))
	mux.HandleFunc("/redirect", s.handleProbe("windows_redirect"))
	mux.HandleFunc("/canonical.html", s.handleProbe("firefox"))
	mux.HandleFunc("/success.txt", s.handleProbe("firefox"))

	// Portal UI & Auth
	mux.HandleFunc("GET /portal/login", s.handleLoginPage)
	mux.HandleFunc("POST /portal/login", s.handleLoginSubmit)
	mux.HandleFunc("GET /portal/status", s.handleStatusPage)
	mux.HandleFunc("POST /portal/logout", s.handleLogout)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if _, ok := s.findSession(ip); ok {
			http.Redirect(w, r, "/portal/status", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/portal/login", http.StatusFound)
	})

	return mux
}

func (s *Server) handleProbe(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := s.mgr.Get()
		ip := s.clientIP(r)
		_, authed := s.findSession(ip)

		if !cfg.CaptivePortal.Enabled || authed {
			switch kind {
			case "apple":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"))
			case "android":
				w.WriteHeader(http.StatusNoContent)
			case "windows_connect":
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte("Microsoft Connect Test"))
			case "windows_ncsi":
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte("Microsoft NCSI"))
			case "windows_redirect":
				w.WriteHeader(http.StatusOK)
			case "firefox":
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte("success\n"))
			default:
				w.WriteHeader(http.StatusNoContent)
			}
			return
		}

		orig := url.QueryEscape(r.URL.RequestURI())
		http.Redirect(w, r, "/portal/login?orig="+orig, http.StatusFound)
	}
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	cfg := s.mgr.Get()
	ip := s.clientIP(r)
	if _, ok := s.findSession(ip); ok {
		http.Redirect(w, r, "/portal/status", http.StatusFound)
		return
	}
	errMsg := r.URL.Query().Get("err")
	orig := r.URL.Query().Get("orig")
	s.renderLoginHTML(w, http.StatusOK, cfg.CaptivePortal.BrandTitle, ip, orig, errMsg)
}

func (s *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	ip := s.clientIP(r)
	cfg := s.mgr.Get()
	title := cfg.CaptivePortal.BrandTitle
	orig := r.FormValue("orig")

	if s.isBanned(ip) {
		s.emitEvent("login_blocked", "block", ip, "", "Captive Portal login blocked: IP is temporarily banned")
		s.renderLoginHTML(w, http.StatusTooManyRequests, title, ip, orig, "IP временно заблокирован из-за неудачных попыток входа.")
		return
	}

	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	var matched *config.User
	for i := range cfg.Users {
		if strings.EqualFold(cfg.Users[i].Username, username) {
			matched = &cfg.Users[i]
			break
		}
	}

	if matched == nil || !matched.Enabled || matched.PasswordHash == "" ||
		bcrypt.CompareHashAndPassword([]byte(matched.PasswordHash), []byte(password)) != nil {
		if s.warden != nil {
			s.warden.RecordFailure(ip, "captive_portal")
		}
		s.emitEvent("login_fail", "warn", ip, username, "Captive Portal login failed")
		s.renderLoginHTML(w, http.StatusUnauthorized, title, ip, orig, "Неверный логин, пароль или учётная запись отключена.")
		return
	}

	if s.warden != nil {
		s.warden.RecordSuccess(ip)
	}

	ttlMin := cfg.CaptivePortal.SessionTimeoutMin
	if ttlMin <= 0 {
		ttlMin = 480
	}
	now := time.Now()
	sess := driver.ActiveSession{
		IP:        ip,
		Username:  matched.Username,
		UserID:    matched.ID,
		Groups:    append([]string(nil), matched.Groups...),
		StartedAt: now,
		ExpiresAt: now.Add(time.Duration(ttlMin) * time.Minute),
		Source:    "captive_portal",
	}
	if err := s.drv.AuthorizeSession(sess); err != nil {
		s.emitEvent("login_error", "error", ip, matched.Username, "Captive Portal session activation failed: "+err.Error())
		s.renderLoginHTML(w, http.StatusInternalServerError, title, ip, orig, "Ошибка активации сессии: "+err.Error())
		return
	}
	s.emitEvent("login_ok", "info", ip, matched.Username, "Captive Portal user authenticated")

	if cfg.CaptivePortal.RedirectURL != "" {
		http.Redirect(w, r, cfg.CaptivePortal.RedirectURL, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/portal/status", http.StatusFound)
}

func (s *Server) handleStatusPage(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	sess, ok := s.findSession(ip)
	if !ok {
		http.Redirect(w, r, "/portal/login", http.StatusFound)
		return
	}
	cfg := s.mgr.Get()
	rem := int(time.Until(sess.ExpiresAt).Minutes())
	if rem < 0 {
		rem = 0
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><title>%s</title>
<style>body{font-family:system-ui,sans-serif;background:#020617;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:28px;max-width:420px;width:90%%}
h1{font-size:18px;margin:0 0 8px;color:#34d399}p{font-size:14px;color:#94a3b8;margin:6px 0}
.btn{margin-top:16px;background:#e11d48;color:#fff;border:none;padding:10px 16px;border-radius:8px;cursor:pointer;font-weight:600;width:100%%}</style>
</head><body><div class="card">
<h1>Доступ в интернет открыт</h1>
<p>Портал: <strong>%s</strong></p>
<p>Пользователь: <strong>%s</strong></p>
<p>IP-адрес: <strong>%s</strong></p>
<p>Осталось времени сессии: <strong>%d мин.</strong></p>
<form method="POST" action="/portal/logout"><button class="btn" type="submit">Завершить сессию</button></form>
</div></body></html>`,
		html.EscapeString(cfg.CaptivePortal.BrandTitle),
		html.EscapeString(cfg.CaptivePortal.BrandTitle),
		html.EscapeString(sess.Username),
		html.EscapeString(sess.IP),
		rem,
	)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	user := ""
	if sess, ok := s.findSession(ip); ok {
		user = sess.Username
	}
	_ = s.drv.RevokeSession(ip)
	s.emitEvent("logout", "info", ip, user, "Captive Portal session terminated by user")
	http.Redirect(w, r, "/portal/login", http.StatusFound)
}

func (s *Server) renderLoginHTML(w http.ResponseWriter, code int, title, ip, orig, errMsg string) {
	if strings.TrimSpace(title) == "" {
		title = "GateControl Corporate Access"
	}
	errBlock := ""
	if errMsg != "" {
		errBlock = fmt.Sprintf(`<div class="err">%s</div>`, html.EscapeString(errMsg))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title>
<style>body{font-family:system-ui,sans-serif;background:#020617;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:28px;max-width:380px;width:90%%}
h1{font-size:18px;margin:0 0 6px;color:#fff}.sub{font-size:12px;color:#94a3b8;margin-bottom:18px}
label{display:block;font-size:12px;color:#cbd5e1;margin-bottom:4px}
input{width:100%%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #334155;background:#020617;color:#fff;margin-bottom:12px}
.btn{background:#059669;color:#fff;border:none;padding:10px 16px;border-radius:8px;cursor:pointer;font-weight:600;width:100%%}
.err{background:#4c0519;border:1px solid #be123c;color:#fecdd3;padding:8px 10px;border-radius:8px;font-size:12px;margin-bottom:12px}</style>
</head><body><div class="card">
<h1>%s</h1>
<div class="sub">Авторизация доступа в сеть · IP: %s</div>
%s
<form method="POST" action="/portal/login">
<input type="hidden" name="orig" value="%s" />
<label>Имя пользователя</label><input name="username" required autofocus />
<label>Пароль</label><input name="password" type="password" required />
<button class="btn" type="submit">Войти в сеть</button>
</form></div></body></html>`,
		html.EscapeString(title),
		html.EscapeString(title),
		html.EscapeString(ip),
		errBlock,
		html.EscapeString(orig),
	)
}

func (s *Server) findSession(ip string) (driver.ActiveSession, bool) {
	for _, sess := range s.drv.ListActiveSessions() {
		if sess.IP == ip {
			return sess, true
		}
	}
	return driver.ActiveSession{}, false
}

func (s *Server) isBanned(ip string) bool {
	for _, b := range s.drv.ListBannedIPs() {
		if b.IP == ip {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	if s.drv.Mode() == "mock" {
		if mockIP := strings.TrimSpace(r.Header.Get("X-Mock-Client-IP")); net.ParseIP(mockIP) != nil {
			return mockIP
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
