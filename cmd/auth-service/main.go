package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Config struct {
	ListenAddr         string
	BaseURL            string
	DBPath             string
	AppSecret          string
	CookieName         string
	CookieDomain       string
	AllowedTelegramIDs map[int64]bool
	TelegramBotToken   string
	LinkTTL            time.Duration
	SessionTTL         time.Duration
	AdminToken         string
}

type App struct {
	cfg Config
	db  *sql.DB
	log *slog.Logger
}

type tokenRow struct {
	ID             int64
	TelegramUserID int64
	ExpiresAt      time.Time
	UsedAt         sql.NullTime
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := loadConfig()
	if err != nil {
		logger.Error("config error", "error", err)
		os.Exit(1)
	}

	db, err := sql.Open("sqlite", cfg.DBPath)
	if err != nil {
		logger.Error("open sqlite", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	app := &App{cfg: cfg, db: db, log: logger}
	if err := app.migrate(context.Background()); err != nil {
		logger.Error("migrate sqlite", "error", err)
		os.Exit(1)
	}

	if cfg.TelegramBotToken != "" {
		go app.runTelegramPolling(context.Background())
		logger.Info("telegram polling enabled")
	} else {
		logger.Info("telegram polling disabled; TELEGRAM_BOT_TOKEN is empty")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", app.handleHealthz)
	mux.HandleFunc("GET /_auth/verify", app.handleVerify)
	mux.HandleFunc("GET /_auth/login", app.handleLogin)
	mux.HandleFunc("GET /_auth/logout", app.handleLogout)
	mux.HandleFunc("POST /internal/magic-link", app.handleInternalMagicLink)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	logger.Info("starting auth service", "listen", cfg.ListenAddr, "base_url", cfg.BaseURL, "db", cfg.DBPath)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
}

func loadConfig() (Config, error) {
	allowed, err := parseAllowedIDs(os.Getenv("ALLOWED_TELEGRAM_IDS"))
	if err != nil {
		return Config{}, err
	}
	baseURL := strings.TrimRight(env("BASE_URL", "https://hermes.ruzav.in"), "/")
	if _, err := url.ParseRequestURI(baseURL); err != nil {
		return Config{}, fmt.Errorf("BASE_URL must be valid URL: %w", err)
	}
	secret := os.Getenv("APP_SECRET")
	if len(secret) < 32 {
		return Config{}, fmt.Errorf("APP_SECRET must be set and at least 32 characters")
	}
	linkTTL, err := parseDurationEnv("LINK_TTL", 10*time.Minute)
	if err != nil {
		return Config{}, err
	}
	sessionTTL, err := parseDurationEnv("SESSION_TTL", 7*24*time.Hour)
	if err != nil {
		return Config{}, err
	}
	return Config{
		ListenAddr:         env("LISTEN_ADDR", ":8080"),
		BaseURL:            baseURL,
		DBPath:             env("DB_PATH", "./auth.sqlite3"),
		AppSecret:          secret,
		CookieName:         env("COOKIE_NAME", "hermes_session"),
		CookieDomain:       os.Getenv("COOKIE_DOMAIN"),
		AllowedTelegramIDs: allowed,
		TelegramBotToken:   os.Getenv("TELEGRAM_BOT_TOKEN"),
		LinkTTL:            linkTTL,
		SessionTTL:         sessionTTL,
		AdminToken:         os.Getenv("ADMIN_TOKEN"),
	}, nil
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func parseDurationEnv(key string, fallback time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be a Go duration like 10m or 168h: %w", key, err)
	}
	return d, nil
}

func parseAllowedIDs(raw string) (map[int64]bool, error) {
	ids := map[int64]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid ALLOWED_TELEGRAM_IDS value %q", part)
		}
		ids[id] = true
	}
	return ids, nil
}

func (a *App) migrate(ctx context.Context) error {
	_, err := a.db.ExecContext(ctx, `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS magic_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  telegram_user_id INTEGER NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_hash TEXT NOT NULL UNIQUE,
  telegram_user_id INTEGER NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_magic_tokens_expiry ON magic_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
`)
	return err
}

func (a *App) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 1*time.Second)
	defer cancel()
	if err := a.db.PingContext(ctx); err != nil {
		http.Error(w, "sqlite unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (a *App) handleVerify(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.validSession(r.Context(), r)
	if !ok {
		w.Header().Set("Location", "/_auth/login")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("X-Auth-User", fmt.Sprintf("telegram:%d", userID))
	w.WriteHeader(http.StatusOK)
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`<h1>Login required</h1><p>Send <code>/site</code> to the Telegram bot to get a 10-minute login link.</p>`))
		return
	}

	telegramUserID, err := a.consumeMagicToken(r.Context(), token)
	if err != nil {
		a.log.Warn("magic token rejected", "error", err)
		http.Error(w, "invalid or expired login token", http.StatusUnauthorized)
		return
	}

	session, err := randomToken(32)
	if err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	expiresAt := time.Now().UTC().Add(a.cfg.SessionTTL)
	_, err = a.db.ExecContext(r.Context(), `
INSERT INTO sessions(session_hash, telegram_user_id, expires_at) VALUES (?, ?, ?)
`, a.hash(session), telegramUserID, expiresAt.Format(time.RFC3339Nano))
	if err != nil {
		a.log.Error("insert session", "error", err)
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}

	a.setSessionCookie(w, session, expiresAt)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(a.cfg.CookieName); err == nil && c.Value != "" {
		_, _ = a.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE session_hash = ?`, a.hash(c.Value))
	}
	a.clearSessionCookie(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<h1>Logged out</h1><p>Send <code>/site</code> in Telegram to log in again.</p>`))
}

func (a *App) handleInternalMagicLink(w http.ResponseWriter, r *http.Request) {
	if a.cfg.AdminToken == "" || r.Header.Get("Authorization") != "Bearer "+a.cfg.AdminToken {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req struct {
		TelegramUserID int64 `json:"telegram_user_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if !a.isAllowed(req.TelegramUserID) {
		http.Error(w, "telegram user is not allowed", http.StatusForbidden)
		return
	}
	link, err := a.createMagicLink(r.Context(), req.TelegramUserID)
	if err != nil {
		http.Error(w, "could not create link", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"login_url": link})
}

func (a *App) createMagicLink(ctx context.Context, telegramUserID int64) (string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	expiresAt := time.Now().UTC().Add(a.cfg.LinkTTL)
	_, err = a.db.ExecContext(ctx, `
INSERT INTO magic_tokens(token_hash, telegram_user_id, expires_at) VALUES (?, ?, ?)
`, a.hash(token), telegramUserID, expiresAt.Format(time.RFC3339Nano))
	if err != nil {
		return "", err
	}
	return a.cfg.BaseURL + "/_auth/login?token=" + url.QueryEscape(token), nil
}

func (a *App) consumeMagicToken(ctx context.Context, token string) (int64, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var row tokenRow
	var expiresRaw string
	err = tx.QueryRowContext(ctx, `
SELECT id, telegram_user_id, expires_at, used_at FROM magic_tokens WHERE token_hash = ?
`, a.hash(token)).Scan(&row.ID, &row.TelegramUserID, &expiresRaw, &row.UsedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("token not found")
		}
		return 0, err
	}
	row.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiresRaw)
	if err != nil {
		return 0, err
	}
	if row.UsedAt.Valid {
		return 0, fmt.Errorf("token already used")
	}
	if time.Now().UTC().After(row.ExpiresAt) {
		return 0, fmt.Errorf("token expired")
	}
	if !a.isAllowed(row.TelegramUserID) {
		return 0, fmt.Errorf("telegram user no longer allowed")
	}
	_, err = tx.ExecContext(ctx, `UPDATE magic_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL`, time.Now().UTC().Format(time.RFC3339Nano), row.ID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return row.TelegramUserID, nil
}

func (a *App) validSession(ctx context.Context, r *http.Request) (int64, bool) {
	c, err := r.Cookie(a.cfg.CookieName)
	if err != nil || c.Value == "" {
		return 0, false
	}
	var userID int64
	var expiresRaw string
	err = a.db.QueryRowContext(ctx, `SELECT telegram_user_id, expires_at FROM sessions WHERE session_hash = ?`, a.hash(c.Value)).Scan(&userID, &expiresRaw)
	if err != nil {
		return 0, false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, expiresRaw)
	if err != nil || time.Now().UTC().After(expiresAt) || !a.isAllowed(userID) {
		_, _ = a.db.ExecContext(ctx, `DELETE FROM sessions WHERE session_hash = ?`, a.hash(c.Value))
		return 0, false
	}
	_, _ = a.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE session_hash = ?`, time.Now().UTC().Format(time.RFC3339Nano), a.hash(c.Value))
	return userID, true
}

func (a *App) setSessionCookie(w http.ResponseWriter, value string, expiresAt time.Time) {
	cookie := &http.Cookie{
		Name:     a.cfg.CookieName,
		Value:    value,
		Path:     "/",
		Domain:   a.cfg.CookieDomain,
		Expires:  expiresAt,
		MaxAge:   int(time.Until(expiresAt).Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, cookie)
}

func (a *App) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cfg.CookieName,
		Value:    "",
		Path:     "/",
		Domain:   a.cfg.CookieDomain,
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *App) isAllowed(telegramUserID int64) bool {
	return a.cfg.AllowedTelegramIDs[telegramUserID]
}

func (a *App) hash(raw string) string {
	mac := hmac.New(sha256.New, []byte(a.cfg.AppSecret))
	_, _ = mac.Write([]byte(raw))
	return hex.EncodeToString(mac.Sum(nil))
}

func randomToken(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// Telegram long polling. This keeps the MVP self-contained: send /site to the
// configured bot and it replies with a one-time 10-minute login link.
func (a *App) runTelegramPolling(ctx context.Context) {
	client := &http.Client{Timeout: 30 * time.Second}
	offset := int64(0)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		updates, err := a.telegramGetUpdates(ctx, client, offset)
		if err != nil {
			a.log.Warn("telegram getUpdates failed", "error", err)
			time.Sleep(5 * time.Second)
			continue
		}
		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			a.handleTelegramUpdate(ctx, client, upd)
		}
	}
}

type tgGetUpdatesResp struct {
	OK     bool       `json:"ok"`
	Result []tgUpdate `json:"result"`
}

type tgUpdate struct {
	UpdateID int64      `json:"update_id"`
	Message  *tgMessage `json:"message"`
}

type tgMessage struct {
	MessageID int64   `json:"message_id"`
	Text      string  `json:"text"`
	Chat      tgChat  `json:"chat"`
	From      *tgUser `json:"from"`
}

type tgChat struct {
	ID int64 `json:"id"`
}

type tgUser struct {
	ID int64 `json:"id"`
}

func (a *App) telegramGetUpdates(ctx context.Context, client *http.Client, offset int64) ([]tgUpdate, error) {
	u := fmt.Sprintf("https://api.telegram.org/bot%s/getUpdates?timeout=25&offset=%d&allowed_updates=%s", a.cfg.TelegramBotToken, offset, url.QueryEscape(`["message"]`))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("telegram status %d", resp.StatusCode)
	}
	var out tgGetUpdatesResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if !out.OK {
		return nil, fmt.Errorf("telegram ok=false")
	}
	return out.Result, nil
}

func (a *App) handleTelegramUpdate(ctx context.Context, client *http.Client, upd tgUpdate) {
	if upd.Message == nil || upd.Message.From == nil {
		return
	}
	text := strings.TrimSpace(upd.Message.Text)
	cmd := strings.Fields(text)
	if len(cmd) == 0 || !strings.HasPrefix(cmd[0], "/site") {
		return
	}
	userID := upd.Message.From.ID
	if !a.isAllowed(userID) {
		a.log.Warn("telegram /site denied", "telegram_user_id", userID, "chat_id", upd.Message.Chat.ID)
		_ = a.telegramSendMessage(ctx, client, upd.Message.Chat.ID, "Access denied.")
		return
	}
	link, err := a.createMagicLink(ctx, userID)
	if err != nil {
		a.log.Error("create magic link", "error", err)
		_ = a.telegramSendMessage(ctx, client, upd.Message.Chat.ID, "Could not create login link. Try again later.")
		return
	}
	msg := "Login link for hermes.ruzav.in, valid for " + a.cfg.LinkTTL.String() + " and single-use:\n" + link
	_ = a.telegramSendMessage(ctx, client, upd.Message.Chat.ID, msg)
}

func (a *App) telegramSendMessage(ctx context.Context, client *http.Client, chatID int64, text string) error {
	form := url.Values{}
	form.Set("chat_id", strconv.FormatInt(chatID, 10))
	form.Set("text", text)
	u := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", a.cfg.TelegramBotToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("telegram sendMessage status %d", resp.StatusCode)
	}
	return nil
}
