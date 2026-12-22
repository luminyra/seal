package origin

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSame(t *testing.T) {
	redirected := func(from, to string) *http.Request {
		first := httptest.NewRequest(http.MethodGet, from, nil)
		next := httptest.NewRequest(http.MethodGet, to, nil)
		next.Response = &http.Response{Request: first}
		return next
	}
	chain := redirected("https://api.example/a", "https://api.example/b")
	last := httptest.NewRequest(http.MethodGet, "https://evil.example/c", nil)
	last.Response = &http.Response{Request: chain}
	for _, tc := range []struct {
		r    *http.Request
		want bool
	}{
		{httptest.NewRequest(http.MethodGet, "https://api.example/a", nil), true},
		{redirected("https://api.example/a", "https://API.example:443/b"), true},
		{redirected("http://api.example/a", "http://api.example:80/b"), true},
		{redirected("https://api.example/a", "http://api.example/b"), false},
		{redirected("https://api.example/a", "https://api.example:8443/b"), false},
		{redirected("https://api.example/a", "https://www.api.example/b"), false},
		{chain, true},
		{last, false},
	} {
		if got := Same(tc.r); got != tc.want {
			t.Errorf("%s: got %v", tc.r.URL, got)
		}
	}
}
