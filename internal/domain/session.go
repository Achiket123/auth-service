package domain

import (
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxUserAgentLen is the maximum number of Unicode characters stored for a session User-Agent.
const MaxUserAgentLen = 512

// SessionMetadata captures optional client metadata attached to a refresh-token session.
type SessionMetadata struct {
	UserAgent string
	IPAddress string
}

// Session represents an active refresh-token session family without exposing any token material.
type Session struct {
	ID         string
	UserID     string
	Device     string
	UserAgent  string
	IPAddress  string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	ExpiresAt  time.Time
}

// NormalizeSessionMetadata sanitizes and truncates client metadata before persistence.
func NormalizeSessionMetadata(meta SessionMetadata) SessionMetadata {
	return SessionMetadata{
		UserAgent: sanitizeUserAgent(meta.UserAgent),
		IPAddress: sanitizeIPAddress(meta.IPAddress),
	}
}

func sanitizeUserAgent(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	count := 0
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if count >= MaxUserAgentLen {
			break
		}
		b.WriteRune(r)
		count++
	}
	if utf8.RuneCountInString(b.String()) == 0 {
		return ""
	}
	return strings.TrimSpace(b.String())
}

func sanitizeIPAddress(raw string) string {
	candidate := strings.TrimSpace(raw)
	if candidate == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(candidate); err == nil {
		candidate = host
	}
	addr, err := netip.ParseAddr(candidate)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

// ParseDevice returns a concise human-readable device/client label derived from a User-Agent string.
// Returns an empty string when no user-agent is available.
func ParseDevice(userAgent string) string {
	ua := strings.TrimSpace(userAgent)
	if ua == "" {
		return ""
	}
	lower := strings.ToLower(ua)

	var client string
	switch {
	case strings.Contains(lower, "edg/"), strings.Contains(lower, "edge/"):
		client = "Edge"
	case strings.Contains(lower, "opr/"), strings.Contains(lower, "opera"):
		client = "Opera"
	case strings.Contains(lower, "chrome/"), strings.Contains(lower, "crios/"):
		client = "Chrome"
	case strings.Contains(lower, "firefox/"), strings.Contains(lower, "fxios/"):
		client = "Firefox"
	case strings.Contains(lower, "safari/") && strings.Contains(lower, "version/"):
		client = "Safari"
	case strings.Contains(lower, "curl/"):
		client = "curl"
	case strings.Contains(lower, "postmanruntime/"):
		client = "Postman"
	case strings.Contains(lower, "go-http-client/"):
		client = "Go HTTP Client"
	case strings.Contains(lower, "python-requests/"):
		client = "Python Requests"
	}

	var osName string
	switch {
	case strings.Contains(lower, "iphone"):
		osName = "iOS"
	case strings.Contains(lower, "ipad"):
		osName = "iPadOS"
	case strings.Contains(lower, "android"):
		osName = "Android"
	case strings.Contains(lower, "windows"):
		osName = "Windows"
	case strings.Contains(lower, "mac os x"), strings.Contains(lower, "macintosh"):
		osName = "macOS"
	case strings.Contains(lower, "cros"):
		osName = "ChromeOS"
	case strings.Contains(lower, "linux"):
		osName = "Linux"
	}

	switch {
	case client != "" && osName != "":
		return client + " on " + osName
	case client != "":
		return client
	case osName != "":
		return osName
	default:
		return "Unknown client"
	}
}
