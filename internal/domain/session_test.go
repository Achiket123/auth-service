package domain

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNormalizeSessionMetadata(t *testing.T) {
	longUA := strings.Repeat("a", MaxUserAgentLen+40)
	meta := NormalizeSessionMetadata(SessionMetadata{
		UserAgent: "  Mozilla/5.0\r\n\x00" + longUA + "  ",
		IPAddress: "203.0.113.42:54321",
	})
	if strings.ContainsAny(meta.UserAgent, "\r\n\x00") {
		t.Fatalf("expected control characters stripped, got %q", meta.UserAgent)
	}
	if utf8.RuneCountInString(meta.UserAgent) != MaxUserAgentLen {
		t.Fatalf("user agent length = %d, want %d", utf8.RuneCountInString(meta.UserAgent), MaxUserAgentLen)
	}
	if meta.IPAddress != "203.0.113.42" {
		t.Fatalf("ip = %q, want %q", meta.IPAddress, "203.0.113.42")
	}

	// IPv6 with port and IPv4-mapped IPv6
	ipv6 := NormalizeSessionMetadata(SessionMetadata{IPAddress: "[2001:db8::1]:443"})
	if ipv6.IPAddress != "2001:db8::1" {
		t.Fatalf("ipv6 = %q, want %q", ipv6.IPAddress, "2001:db8::1")
	}
	mapped := NormalizeSessionMetadata(SessionMetadata{IPAddress: "::ffff:192.0.2.5"})
	if mapped.IPAddress != "192.0.2.5" {
		t.Fatalf("mapped ip = %q, want %q", mapped.IPAddress, "192.0.2.5")
	}

	// Invalid IP discarded cleanly
	bad := NormalizeSessionMetadata(SessionMetadata{UserAgent: "   \t\n ", IPAddress: "not-an-ip"})
	if bad.UserAgent != "" || bad.IPAddress != "" {
		t.Fatalf("expected empty sanitized metadata, got %+v", bad)
	}
}

func TestParseDevice(t *testing.T) {
	cases := []struct {
		ua   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", "Chrome on macOS"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0", "Edge on Windows"},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "Firefox on Linux"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1", "Safari on iOS"},
		{"curl/8.4.0", "curl"},
		{"MyCustomApp/1.0", "Unknown client"},
	}

	for _, tc := range cases {
		if got := ParseDevice(tc.ua); got != tc.want {
			t.Errorf("ParseDevice(%q) = %q, want %q", tc.ua, got, tc.want)
		}
	}
}
