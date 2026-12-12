package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// CaptchaConfig holds optional external captcha solver API settings.
// Supported providers via env vars:
//   CAPTCHA_PROVIDER=2captcha|capsolver|anticaptcha (or auto-detected from API key)
//   CAPTCHA_API_KEY=<key>
//   CAPTCHA_SOLVER_TIMEOUT_SEC=45
//   CAPTCHA_COOLDOWN_MINUTES=30
type CaptchaConfig struct {
	Provider        string
	APIKey          string
	TimeoutSec      int
	CooldownMinutes int
}

type CaptchaChallenge struct {
	Kind       string // "hcaptcha", "recaptcha_v2", "turnstile", "checkpoint_token", "unknown"
	SiteKey    string
	PageURL    string
	UserAgent  string
	ProxyURL   string
	Enterprise bool
}

var (
	_hcaptchaSiteKeyRe  = regexp.MustCompile(`(?i)(?:hcaptcha\.com/1/api\.js\?[^"'\s]*?sitekey=|data-hcaptcha-sitekey=["']|hcaptchaSiteKey["']?\s*[:=]\s*["']|sitekey["']?\s*[:=]\s*["'])([a-f0-9-]{20,64})`)
	_recaptchaSiteKeyRe = regexp.MustCompile(`(?i)(?:recaptcha/(?:api|enterprise)\.js\?[^"'\s]*?(?:render|k)=|data-sitekey=["']|siteKey["']?\s*[:=]\s*["'])([0-9A-Za-z_-]{30,50})`)
	_turnstileSiteKeyRe = regexp.MustCompile(`(?i)(?:challenges\.cloudflare\.com/turnstile/v0/api\.js\?[^"'\s]*?sitekey=|data-sitekey=["'])([0-9A-Za-z_-]{15,60})`)
	_checkpointTokenRe  = regexp.MustCompile(`(?i)"(?:checkpointData|challengeToken|captchaToken|challenge_token)"\s*:\s*"([^"]{12,})"`)
)

type captchaSiteState struct {
	expiresAt time.Time
	hits      int
}

var (
	captchaFailMu    sync.RWMutex
	captchaFailSites = map[string]captchaSiteState{}
	globalCaptchaCfg = loadCaptchaConfig()
)

func loadCaptchaConfig() CaptchaConfig {
	timeout := 45
	if v := strings.TrimSpace(os.Getenv("CAPTCHA_SOLVER_TIMEOUT_SEC")); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n >= 10 && n <= 180 {
			timeout = n
		}
	}
	cooldownMin := 30
	if v := strings.TrimSpace(os.Getenv("CAPTCHA_COOLDOWN_MINUTES")); v != "" {
		var m int
		if _, err := fmt.Sscanf(v, "%d", &m); err == nil && m >= 1 && m <= 1440 {
			cooldownMin = m
		}
	}
	apiKey := strings.TrimSpace(os.Getenv("CAPTCHA_API_KEY"))
	provider := strings.ToLower(strings.TrimSpace(os.Getenv("CAPTCHA_PROVIDER")))
	if provider == "" && apiKey != "" {
		if strings.HasPrefix(apiKey, "CAP-") {
			provider = "capsolver"
		} else {
			provider = "2captcha"
		}
	}
	return CaptchaConfig{
		Provider:        provider,
		APIKey:          apiKey,
		TimeoutSec:      timeout,
		CooldownMinutes: cooldownMin,
	}
}

func normalizeSiteKey(siteURL string) string {
	s := strings.ToLower(strings.TrimSpace(siteURL))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimRight(s, "/")
	if idx := strings.Index(s, "/"); idx != -1 {
		s = s[:idx]
	}
	return s
}

func recordCaptchaSite(siteURL string) {
	key := normalizeSiteKey(siteURL)
	if key == "" {
		return
	}
	mins := globalCaptchaCfg.CooldownMinutes
	if mins <= 0 {
		mins = 30
	}
	if globalCaptchaCfg.APIKey != "" && mins > 15 {
		mins = 15
	}
	captchaFailMu.Lock()
	prev := captchaFailSites[key]
	hits := prev.hits + 1
	effectiveMins := mins
	if hits >= 3 {
		effectiveMins = mins * 2
	}
	captchaFailSites[key] = captchaSiteState{
		expiresAt: time.Now().Add(time.Duration(effectiveMins) * time.Minute),
		hits:      hits,
	}
	captchaFailMu.Unlock()
}

func isCaptchaCoolingDown(siteURL string) bool {
	key := normalizeSiteKey(siteURL)
	if key == "" {
		return false
	}
	captchaFailMu.RLock()
	st, ok := captchaFailSites[key]
	captchaFailMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(st.expiresAt) {
		captchaFailMu.Lock()
		delete(captchaFailSites, key)
		captchaFailMu.Unlock()
		return false
	}
	return true
}

func captchaSkippedCount() int {
	now := time.Now()
	captchaFailMu.Lock()
	defer captchaFailMu.Unlock()
	for k, st := range captchaFailSites {
		if now.After(st.expiresAt) {
			delete(captchaFailSites, k)
		}
	}
	return len(captchaFailSites)
}

func detectCaptchaChallenge(raw string, pageURL string, userAgent string, proxyURL string) *CaptchaChallenge {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	up := strings.ToUpper(raw)
	hasChallengeMarker := false
	for _, marker := range []string{
		"CAPTCHA_REQUIRED",
		`"CODE":"CAPTCHA_REQUIRED"`,
		"CAPTCHA CHALLENGE",
		"HCAPTCHA",
		"H-CAPTCHA",
		"RECAPTCHA",
		"G-RECAPTCHA",
		"TURNSTILE",
		"CF-CHALLENGE",
		"CHALLENGE-PLATFORM",
		"CHECKPOINTDENIED",
		"CHECKPOINT_DENIED",
		"CHALLENGE_REQUIRED",
		"HUMAN_VERIFICATION",
		"VERIFY YOU ARE HUMAN",
		"BOT_CHALLENGE",
	} {
		if strings.Contains(up, marker) {
			hasChallengeMarker = true
			break
		}
	}
	if !hasChallengeMarker {
		return nil
	}
	ch := &CaptchaChallenge{
		Kind:      "unknown",
		PageURL:   pageURL,
		UserAgent: userAgent,
		ProxyURL:  proxyURL,
	}
	if m := _hcaptchaSiteKeyRe.FindStringSubmatch(raw); len(m) > 1 {
		ch.Kind = "hcaptcha"
		ch.SiteKey = m[1]
		return ch
	}
	if m := _recaptchaSiteKeyRe.FindStringSubmatch(raw); len(m) > 1 {
		ch.Kind = "recaptcha_v2"
		ch.SiteKey = m[1]
		ch.Enterprise = strings.Contains(strings.ToLower(raw), "enterprise.js")
		return ch
	}
	if m := _turnstileSiteKeyRe.FindStringSubmatch(raw); len(m) > 1 {
		ch.Kind = "turnstile"
		ch.SiteKey = m[1]
		return ch
	}
	if strings.Contains(up, "TURNSTILE") {
		ch.Kind = "turnstile"
		return ch
	}
	if strings.Contains(up, "HCAPTCHA") || strings.Contains(up, "H-CAPTCHA") {
		ch.Kind = "hcaptcha"
		return ch
	}
	if strings.Contains(up, "RECAPTCHA") {
		ch.Kind = "recaptcha_v2"
		return ch
	}
	if m := _checkpointTokenRe.FindStringSubmatch(raw); len(m) > 1 {
		ch.Kind = "checkpoint_token"
		ch.SiteKey = m[1]
	}
	return ch
}

func solveCaptcha(ctx context.Context, cfg CaptchaConfig, ch *CaptchaChallenge) (string, error) {
	if ch == nil {
		return "", errors.New("nil captcha challenge")
	}
	if cfg.APIKey == "" {
		return "", errors.New("CAPTCHA_API_KEY not configured")
	}
	if ch.SiteKey == "" {
		return "", fmt.Errorf("missing sitekey for challenge kind %s", ch.Kind)
	}
	timeout := cfg.TimeoutSec
	if timeout <= 0 {
		timeout = 45
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	switch cfg.Provider {
	case "capsolver":
		return solveWithCapSolver(runCtx, cfg.APIKey, ch)
	case "anticaptcha":
		return solveWithAntiCaptcha(runCtx, cfg.APIKey, ch)
	case "2captcha", "":
		return solveWith2Captcha(runCtx, cfg.APIKey, ch)
	default:
		return "", fmt.Errorf("unsupported captcha provider: %s", cfg.Provider)
	}
}

func solveWithCapSolver(ctx context.Context, apiKey string, ch *CaptchaChallenge) (string, error) {
	taskType := "HCaptchaTaskProxyLess"
	switch ch.Kind {
	case "recaptcha_v2":
		if ch.Enterprise {
			taskType = "ReCaptchaV2EnterpriseTaskProxyLess"
		} else {
			taskType = "ReCaptchaV2TaskProxyLess"
		}
	case "turnstile":
		taskType = "AntiTurnstileTaskProxyLess"
	}
	task := map[string]interface{}{
		"type":       taskType,
		"websiteURL": ch.PageURL,
		"websiteKey": ch.SiteKey,
	}
	if ch.UserAgent != "" {
		task["userAgent"] = ch.UserAgent
	}
	createPayload, err := json.Marshal(map[string]interface{}{
		"clientKey": apiKey,
		"task":      task,
	})
	if err != nil {
		return "", err
	}
	httpClient := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.capsolver.com/createTask", bytes.NewReader(createPayload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	var createRes struct {
		ErrorID          int    `json:"errorId"`
		ErrorCode        string `json:"errorCode"`
		ErrorDescription string `json:"errorDescription"`
		TaskID           string `json:"taskId"`
	}
	if err := json.Unmarshal(body, &createRes); err != nil {
		return "", err
	}
	if createRes.ErrorID != 0 || createRes.TaskID == "" {
		return "", fmt.Errorf("capsolver createTask failed: %s (%s)", createRes.ErrorCode, createRes.ErrorDescription)
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
			pollPayload, _ := json.Marshal(map[string]interface{}{
				"clientKey": apiKey,
				"taskId":    createRes.TaskID,
			})
			pReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.capsolver.com/getTaskResult", bytes.NewReader(pollPayload))
			if err != nil {
				return "", err
			}
			pReq.Header.Set("Content-Type", "application/json")
			pResp, err := httpClient.Do(pReq)
			if err != nil {
				continue
			}
			pBody, _ := io.ReadAll(pResp.Body)
			pResp.Body.Close()
			var pollRes struct {
				ErrorID          int    `json:"errorId"`
				ErrorCode        string `json:"errorCode"`
				ErrorDescription string `json:"errorDescription"`
				Status           string `json:"status"`
				Solution         struct {
					GRecaptchaResponse string `json:"gRecaptchaResponse"`
					Token              string `json:"token"`
				} `json:"solution"`
			}
			if json.Unmarshal(pBody, &pollRes) != nil {
				continue
			}
			if pollRes.ErrorID != 0 {
				return "", fmt.Errorf("capsolver getTaskResult failed: %s (%s)", pollRes.ErrorCode, pollRes.ErrorDescription)
			}
			if pollRes.Status == "ready" {
				if pollRes.Solution.GRecaptchaResponse != "" {
					return pollRes.Solution.GRecaptchaResponse, nil
				}
				if pollRes.Solution.Token != "" {
					return pollRes.Solution.Token, nil
				}
				return "", errors.New("capsolver returned ready status with empty solution token")
			}
		}
	}
}

func solveWith2Captcha(ctx context.Context, apiKey string, ch *CaptchaChallenge) (string, error) {
	method := "hcaptcha"
	switch ch.Kind {
	case "recaptcha_v2":
		method = "userrecaptcha"
	case "turnstile":
		method = "turnstile"
	}
	form := fmt.Sprintf(
		"key=%s&method=%s&sitekey=%s&pageurl=%s&json=1",
		apiKey, method, ch.SiteKey, ch.PageURL,
	)
	httpClient := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://2captcha.com/in.php", strings.NewReader(form))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	var inRes struct {
		Status  int    `json:"status"`
		Request string `json:"request"`
	}
	if err := json.Unmarshal(body, &inRes); err != nil || inRes.Status != 1 || inRes.Request == "" {
		return "", fmt.Errorf("2captcha submit failed: %s", strings.TrimSpace(string(body)))
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
			pollURL := fmt.Sprintf("https://2captcha.com/res.php?key=%s&action=get&id=%s&json=1", apiKey, inRes.Request)
			pReq, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
			if err != nil {
				return "", err
			}
			pResp, err := httpClient.Do(pReq)
			if err != nil {
				continue
			}
			pBody, _ := io.ReadAll(pResp.Body)
			pResp.Body.Close()
			var outRes struct {
				Status  int    `json:"status"`
				Request string `json:"request"`
			}
			if json.Unmarshal(pBody, &outRes) != nil {
				continue
			}
			if outRes.Status == 1 && outRes.Request != "" {
				return outRes.Request, nil
			}
			if outRes.Request != "CAPCHA_NOT_READY" {
				return "", fmt.Errorf("2captcha poll failed: %s", outRes.Request)
			}
		}
	}
}

func solveWithAntiCaptcha(ctx context.Context, apiKey string, ch *CaptchaChallenge) (string, error) {
	taskType := "HCaptchaTaskProxyless"
	switch ch.Kind {
	case "recaptcha_v2":
		taskType = "RecaptchaV2TaskProxyless"
	case "turnstile":
		taskType = "TurnstileTaskProxyless"
	}
	payload, err := json.Marshal(map[string]interface{}{
		"clientKey": apiKey,
		"task": map[string]interface{}{
			"type":       taskType,
			"websiteURL": ch.PageURL,
			"websiteKey": ch.SiteKey,
			"userAgent":  ch.UserAgent,
		},
	})
	if err != nil {
		return "", err
	}
	httpClient := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anti-captcha.com/createTask", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	var createRes struct {
		ErrorID          int    `json:"errorId"`
		ErrorCode        string `json:"errorCode"`
		ErrorDescription string `json:"errorDescription"`
		TaskID           int64  `json:"taskId"`
	}
	if err := json.Unmarshal(body, &createRes); err != nil || createRes.ErrorID != 0 || createRes.TaskID == 0 {
		return "", fmt.Errorf("anticaptcha createTask failed: %s (%s)", createRes.ErrorCode, createRes.ErrorDescription)
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
			pollBody, _ := json.Marshal(map[string]interface{}{
				"clientKey": apiKey,
				"taskId":    createRes.TaskID,
			})
			pReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anti-captcha.com/getTaskResult", bytes.NewReader(pollBody))
			if err != nil {
				return "", err
			}
			pReq.Header.Set("Content-Type", "application/json")
			pResp, err := httpClient.Do(pReq)
			if err != nil {
				continue
			}
			pBody, _ := io.ReadAll(pResp.Body)
			pResp.Body.Close()
			var pollRes struct {
				ErrorID          int    `json:"errorId"`
				ErrorCode        string `json:"errorCode"`
				ErrorDescription string `json:"errorDescription"`
				Status           string `json:"status"`
				Solution         struct {
					GRecaptchaResponse string `json:"gRecaptchaResponse"`
					Token              string `json:"token"`
				} `json:"solution"`
			}
			if json.Unmarshal(pBody, &pollRes) != nil {
				continue
			}
			if pollRes.ErrorID != 0 {
				return "", fmt.Errorf("anticaptcha getTaskResult failed: %s (%s)", pollRes.ErrorCode, pollRes.ErrorDescription)
			}
			if pollRes.Status == "ready" {
				if pollRes.Solution.GRecaptchaResponse != "" {
					return pollRes.Solution.GRecaptchaResponse, nil
				}
				if pollRes.Solution.Token != "" {
					return pollRes.Solution.Token, nil
				}
				return "", errors.New("anticaptcha returned ready status with empty token")
			}
		}
	}
}

func resolveCaptchaIfPresent(
	ctx context.Context,
	cfg CaptchaConfig,
	rawResponse string,
	pageURL string,
	userAgent string,
	proxyURL string,
	gqlHeaders map[string]string,
	vars map[string]interface{},
) (bool, string) {
	ch := detectCaptchaChallenge(rawResponse, pageURL, userAgent, proxyURL)
	if ch == nil {
		return false, ""
	}
	if cfg.APIKey == "" {
		return false, ""
	}
	token, err := solveCaptcha(ctx, cfg, ch)
	if err != nil || token == "" {
		return false, ""
	}
	if gqlHeaders != nil {
		gqlHeaders["x-captcha-token"] = token
		gqlHeaders["x-hcaptcha-token"] = token
	}
	if vars != nil {
		vars["captchaToken"] = token
	}
	return true, token
}
