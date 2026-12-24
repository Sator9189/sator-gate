package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sator/sator-gate/internal/netwatch"
)

const defaultTelegramAPI = "https://api.telegram.org"

var errCloudDisabled = errors.New("cloud service disabled in local build; configure bot_token and chat_id in telegram.json")

// PingLoop is a no-op in the standalone local build: nothing is sent to external servers.
func PingLoop(context.Context, string, func() bool) {}

// ---- Telegram alerts ----

type tgMsg struct {
	text    string
	actions bool
}

// Telegram sends alerts directly through the user's own Telegram Bot API
// credentials stored in telegram.json (bot_token and chat_id).
type Telegram struct {
	mu           sync.Mutex
	pollMu       sync.Mutex // serializes getUpdates calls between DetectChatID and PollActions to avoid HTTP 409 Conflict
	Secret       string     `json:"secret,omitempty"`
	Linked       bool       `json:"linked,omitempty"`
	BotToken     string     `json:"bot_token,omitempty"`
	ChatID       string     `json:"chat_id,omitempty"`
	Lang         string     `json:"-"` // optional override ("ru" or "en"); defaults to ActiveLanguage()
	apiURL       string
	queue        chan tgMsg
	pollInterval time.Duration
	now          func() time.Time
	lastErr      string
	lastSent     time.Time
}

const maxActionPollGap = 45 * time.Second

func (t *Telegram) nowTime() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// Status returns the last safe delivery error and last successful delivery time.
func (t *Telegram) Status() (linked bool, lastErr string, lastSent time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.directConfiguredLocked(), t.lastErr, t.lastSent
}

var TG = loadTelegram()

func telegramPath() string { return filepath.Join(Dir(), "telegram.json") }

func loadTelegram() *Telegram {
	t := &Telegram{queue: make(chan tgMsg, 20)}
	if b, err := os.ReadFile(telegramPath()); err == nil {
		_ = json.Unmarshal(b, t)
	}
	go t.sender()
	return t
}

func (t *Telegram) lang() string {
	t.mu.Lock()
	l := t.Lang
	t.mu.Unlock()
	if l == "ru" || l == "en" {
		return l
	}
	return ActiveLanguage()
}

func (t *Telegram) baseURL() string {
	t.mu.Lock()
	base := strings.TrimRight(t.apiURL, "/")
	t.mu.Unlock()
	if base == "" {
		return defaultTelegramAPI
	}
	return base
}

func validBotToken(botToken string) bool {
	return botToken != "" && strings.Contains(botToken, ":") && !strings.ContainsAny(botToken, " \t\r\n/?#&")
}

func (t *Telegram) save() error {
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(t, "", "  ")
	tmp := telegramPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, telegramPath())
}

func (t *Telegram) directConfiguredLocked() bool {
	return strings.TrimSpace(t.BotToken) != "" && strings.TrimSpace(t.ChatID) != ""
}

// IsLinked reports whether direct Telegram bot credentials are configured.
func (t *Telegram) IsLinked() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.directConfiguredLocked()
}

// Configure saves the user's own Telegram Bot API credentials locally.
func (t *Telegram) Configure(botToken, chatID string) error {
	botToken = strings.TrimSpace(botToken)
	chatID = strings.TrimSpace(chatID)
	if botToken == "" || chatID == "" {
		return errors.New("bot_token and chat_id are required")
	}
	if !strings.Contains(botToken, ":") || strings.ContainsAny(botToken, " \t\r\n/?#&") {
		return errors.New("invalid bot_token format")
	}
	if strings.ContainsAny(chatID, " \t\r\n/?#&") {
		return errors.New("invalid chat_id format")
	}
	t.mu.Lock()
	prevToken, prevChat, prevLinked := t.BotToken, t.ChatID, t.Linked
	t.BotToken = botToken
	t.ChatID = chatID
	t.Linked = true
	err := t.save()
	if err != nil {
		t.BotToken, t.ChatID, t.Linked = prevToken, prevChat, prevLinked
	}
	t.mu.Unlock()
	return err
}

// Link is disabled without the cloud relay; alerts work via bot_token and chat_id in telegram.json.
func (t *Telegram) Link(context.Context) (string, error) {
	return "", errCloudDisabled
}

// Refresh reloads telegram.json in case the user added bot_token and chat_id manually.
func (t *Telegram) Refresh(context.Context) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if b, err := os.ReadFile(telegramPath()); err == nil {
		var disk Telegram
		if json.Unmarshal(b, &disk) == nil {
			t.BotToken = disk.BotToken
			t.ChatID = disk.ChatID
		}
	}
	return t.directConfiguredLocked()
}

// Unlink clears Telegram bot credentials locally, rolling back memory if disk write fails.
func (t *Telegram) Unlink(context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	prevSecret, prevLinked, prevToken, prevChat := t.Secret, t.Linked, t.BotToken, t.ChatID
	t.Secret, t.Linked, t.BotToken, t.ChatID = "", false, "", ""
	if err := t.save(); err != nil {
		t.Secret, t.Linked, t.BotToken, t.ChatID = prevSecret, prevLinked, prevToken, prevChat
		return err
	}
	t.lastErr = ""
	return nil
}

// sanitizeNetErr strips URLs (which contain the Telegram bot token) from net/http errors.
func sanitizeNetErr(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "network timeout"
		}
		if ue.Err != nil {
			return Mask(ue.Err.Error())
		}
		return "network error"
	}
	return Mask(err.Error())
}

// Send queues an alert without action buttons; it never blocks the caller.
func (t *Telegram) Send(text string) {
	t.SendWithActions(text, false)
}

// SendWithActions queues an alert and optionally attaches safe inline action buttons.
func (t *Telegram) SendWithActions(text string, actions bool) {
	if !t.IsLinked() {
		return
	}
	select {
	case t.queue <- tgMsg{text: text, actions: actions}:
	default:
		t.mu.Lock()
		t.lastErr = "alert queue full"
		t.mu.Unlock()
		Logf("telegram: alert queue full, dropped message")
	}
}

func (t *Telegram) sendDirect(ctx context.Context, token, chatID, text string, actions ...bool) error {
	base := t.baseURL()
	withActions := len(actions) > 0 && actions[0]
	body := map[string]any{
		"chat_id": chatID,
		"text":    text,
	}
	if withActions {
		checkLabel, pauseLabel := "Проверить IP", "Пауза 15 мин"
		if t.lang() == "en" {
			checkLabel, pauseLabel = "Check IP", "Pause 15m"
		}
		body["reply_markup"] = map[string]any{
			"inline_keyboard": [][]map[string]string{{
				{"text": checkLabel, "callback_data": "sator:check"},
				{"text": pauseLabel, "callback_data": "sator:pause15"},
			}},
		}
	}
	payload, _ := json.Marshal(body)
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", base, strings.TrimSpace(token))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("telegram request build failed: %s", sanitizeNetErr(err))
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := netwatch.HTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return fmt.Errorf("telegram network error: %s", sanitizeNetErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram bot API: %s", resp.Status)
	}
	return nil
}

type tgChat struct {
	ID        int64  `json:"id"`
	Title     string `json:"title"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}

type tgMessage struct {
	Chat tgChat `json:"chat"`
}

type tgChatMemberUpdated struct {
	Chat tgChat `json:"chat"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	Data    string     `json:"data"`
	Message *tgMessage `json:"message"`
}

type tgUpdate struct {
	UpdateID      int64                `json:"update_id"`
	Message       *tgMessage           `json:"message"`
	EditedMessage *tgMessage           `json:"edited_message"`
	MyChatMember  *tgChatMemberUpdated `json:"my_chat_member"`
	CallbackQuery *tgCallbackQuery     `json:"callback_query"`
}

type tgUpdatesResp struct {
	OK          bool       `json:"ok"`
	Description string     `json:"description"`
	Result      []tgUpdate `json:"result"`
}

func formatChatLabel(c tgChat) string {
	name := strings.TrimSpace(strings.TrimSpace(c.FirstName + " " + c.LastName))
	if name == "" {
		name = strings.TrimSpace(c.Title)
	}
	user := strings.TrimSpace(c.Username)
	switch {
	case name != "" && user != "":
		return name + " (@" + user + ")"
	case user != "":
		return "@" + user
	default:
		return name
	}
}

// DetectChatID queries getUpdates for botToken and returns the most recent chat ID and display label.
func (t *Telegram) DetectChatID(ctx context.Context, botToken string) (chatID string, label string, err error) {
	botToken = strings.TrimSpace(botToken)
	if !validBotToken(botToken) {
		if t.lang() == "en" {
			return "", "", errors.New("Invalid bot token format")
		}
		return "", "", errors.New("Неверный формат токена бота")
	}
	endpoint := fmt.Sprintf("%s/bot%s/getUpdates?limit=10&timeout=1&allowed_updates=%%5B%%22message%%22,%%22edited_message%%22,%%22my_chat_member%%22,%%22callback_query%%22%%5D", t.baseURL(), botToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", fmt.Errorf("telegram request build failed: %s", sanitizeNetErr(err))
	}
	t.pollMu.Lock()
	resp, err := netwatch.HTTPClient(10 * time.Second).Do(req)
	if err != nil {
		t.pollMu.Unlock()
		return "", "", fmt.Errorf("telegram network error: %s", sanitizeNetErr(err))
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	t.pollMu.Unlock()
	if readErr != nil {
		return "", "", fmt.Errorf("telegram read failed: %s", sanitizeNetErr(readErr))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("telegram bot API: %s", resp.Status)
	}
	var parsed tgUpdatesResp
	if err := json.Unmarshal(raw, &parsed); err != nil || !parsed.OK {
		if parsed.Description != "" {
			return "", "", errors.New(Mask(parsed.Description))
		}
		return "", "", errors.New("telegram bot API returned an invalid response")
	}
	for i := len(parsed.Result) - 1; i >= 0; i-- {
		u := parsed.Result[i]
		var chat *tgChat
		switch {
		case u.Message != nil && u.Message.Chat.ID != 0:
			chat = &u.Message.Chat
		case u.MyChatMember != nil && u.MyChatMember.Chat.ID != 0:
			chat = &u.MyChatMember.Chat
		case u.EditedMessage != nil && u.EditedMessage.Chat.ID != 0:
			chat = &u.EditedMessage.Chat
		case u.CallbackQuery != nil && u.CallbackQuery.Message != nil && u.CallbackQuery.Message.Chat.ID != 0:
			chat = &u.CallbackQuery.Message.Chat
		}
		if chat != nil {
			return strconv.FormatInt(chat.ID, 10), formatChatLabel(*chat), nil
		}
	}
	if t.lang() == "en" {
		return "", "", errors.New("Send /start to your bot in Telegram and click the button again")
	}
	return "", "", errors.New("Напишите /start своему боту в Telegram и нажмите кнопку ещё раз")
}

func (t *Telegram) answerCallback(ctx context.Context, base, token, callbackID, text string) {
	if callbackID == "" {
		return
	}
	answer := map[string]string{"callback_query_id": callbackID}
	if text != "" {
		answer["text"] = text
	}
	payload, _ := json.Marshal(answer)
	endpoint := fmt.Sprintf("%s/bot%s/answerCallbackQuery", base, token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := netwatch.HTTPClient(5 * time.Second).Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}
}

// PollActions polls getUpdates every 4 seconds when linked and enabled, handling
// only sator:check and sator:pause15 callbacks strictly from the configured ChatID.
// Pre-existing callbacks accumulated while SATOR Gate was closed, while buttons were
// disabled, or across a Mac sleep / long offline gap are acknowledged and skipped.
func (t *Telegram) PollActions(ctx context.Context, enabled func() bool, handle func(cmd string)) {
	interval := t.pollInterval
	if interval <= 0 {
		interval = 4 * time.Second
	}
	var (
		offset       int64
		lastToken    string
		seeded       bool
		wasEnabled   bool
		lastPollWall time.Time
	)

	pollOnce := func() {
		if ctx.Err() != nil || enabled == nil || !enabled() {
			wasEnabled = false
			return
		}
		if !wasEnabled {
			wasEnabled = true
			seeded = false
			lastPollWall = time.Time{}
		}
		t.mu.Lock()
		token := strings.TrimSpace(t.BotToken)
		wantChat := strings.TrimSpace(t.ChatID)
		base := strings.TrimRight(t.apiURL, "/")
		t.mu.Unlock()
		if token == "" || wantChat == "" {
			return
		}
		if base == "" {
			base = defaultTelegramAPI
		}
		if token != lastToken {
			lastToken = token
			offset = 0
			seeded = false
			lastPollWall = time.Time{}
		}
		q := "timeout=2&allowed_updates=%5B%22callback_query%22%5D"
		if offset > 0 {
			q += "&offset=" + strconv.FormatInt(offset, 10)
		}
		reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		endpoint := fmt.Sprintf("%s/bot%s/getUpdates?%s", base, token, q)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			return
		}
		t.pollMu.Lock()
		resp, err := netwatch.HTTPClient(10 * time.Second).Do(req)
		if err != nil {
			t.pollMu.Unlock()
			return
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		t.pollMu.Unlock()
		if rerr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return
		}
		var parsed tgUpdatesResp
		if json.Unmarshal(raw, &parsed) != nil || !parsed.OK {
			return
		}
		nowWall := t.nowTime().Round(0)
		skipStale := !seeded || (!lastPollWall.IsZero() && nowWall.Sub(lastPollWall) > maxActionPollGap)
		seeded = true
		lastPollWall = nowWall

		for _, u := range parsed.Result {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			cb := u.CallbackQuery
			if cb == nil || cb.Message == nil {
				continue
			}
			gotChat := strconv.FormatInt(cb.Message.Chat.ID, 10)
			if gotChat != wantChat {
				continue // strictly ignore foreign chats
			}
			var cmd string
			switch cb.Data {
			case "sator:check":
				cmd = "check"
			case "sator:pause15":
				cmd = "pause15"
			default:
				continue
			}
			if skipStale {
				text := "Нажатие устарело, повторите"
				if t.lang() == "en" {
					text = "This button press expired. Please try again"
				}
				t.answerCallback(reqCtx, base, token, cb.ID, text)
				Logf("telegram: skipped queued callback %q after startup or sleep", cmd)
				continue
			}
			t.answerCallback(reqCtx, base, token, cb.ID, "")
			if handle != nil {
				handle(cmd)
			}
		}
	}

	pollOnce()
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			pollOnce()
		}
	}
}

func (t *Telegram) sender() {
	for msg := range t.queue {
		t.mu.Lock()
		token, chatID := t.BotToken, t.ChatID
		t.mu.Unlock()
		if strings.TrimSpace(token) == "" || strings.TrimSpace(chatID) == "" {
			continue
		}
		var lastErr error
		for try := 0; try < 3; try++ {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			err := t.sendDirect(ctx, token, chatID, msg.text, msg.actions)
			cancel()
			if err == nil {
				lastErr = nil
				break
			}
			lastErr = err
			time.Sleep(time.Duration(try+1) * 10 * time.Second) // the VPN may still be reconnecting
		}
		if lastErr != nil {
			safe := sanitizeNetErr(lastErr)
			t.mu.Lock()
			t.lastErr = safe
			t.mu.Unlock()
			Logf("telegram: failed to deliver alert after 3 attempts: %s", safe)
		} else {
			t.mu.Lock()
			t.lastErr = ""
			t.lastSent = time.Now()
			t.mu.Unlock()
		}
	}
}
