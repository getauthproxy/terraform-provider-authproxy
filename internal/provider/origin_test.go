package provider

import "testing"

// originOf drops a URL's default port, as a URL origin does (443 for https, 80 for http).
func TestOriginOfDropsDefaultPorts(t *testing.T) {
	for in, want := range map[string]string{
		"https://A.example.com:443/x": "https://a.example.com",
		"http://a.example.com:80/x":   "http://a.example.com",
		"http://a.example.com:443/x":  "http://a.example.com:443",
		"https://a.example.com:80/x":  "https://a.example.com:80",
		"HTTP://a.example.com:80":     "http://a.example.com",
		"not a url":                   "",
	} {
		if got := originOf(in); got != want {
			t.Errorf("originOf(%q) = %q, want %q", in, got, want)
		}
	}
}
