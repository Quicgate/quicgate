package engine

import "testing"

// The destination after a login stays on this host, however a browser reads it.
func TestSafeReturnStaysOnThisHost(t *testing.T) {
	for _, dest := range []string{
		"", "evil.com", "https://evil.com/", "javascript:alert(1)",
		"//evil.com", "/\\evil.com", "\\\\evil.com", "/a\\b",
		"/\t/evil.com", "\t//evil.com", "/\n/evil.com", "/\r/evil.com", "/a\r\nSet-Cookie: x=y",
		"/\x00/evil.com", "/\x7f/evil.com",
	} {
		if got := safeReturn(dest); got != "/" {
			t.Errorf("safeReturn(%q) = %q, want /", dest, got)
		}
	}
	for _, dest := range []string{"/", "/app", "/app/?a=1&b=//x", "/%09/evil.com", "/caf%C3%A9", "/café"} {
		if got := safeReturn(dest); got != dest {
			t.Errorf("safeReturn(%q) = %q, want it unchanged", dest, got)
		}
	}
}
