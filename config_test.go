package seal

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fieldsOf returns the keys that err names, in order.
func fieldsOf(err error) []string {
	var fields []string
	var walk func(error)
	walk = func(err error) {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			for _, e := range joined.Unwrap() {
				walk(e)
			}
			return
		}
		if f, ok := errors.AsType[fieldError](err); ok {
			fields = append(fields, f.Field())
		}
	}
	walk(err)
	return fields
}

func TestConfigValidate(t *testing.T) {
	for _, tc := range []struct {
		cfg  interface{ Validate() error }
		want []string
	}{
		{VerifierConfig{Issuer: "i", Audience: []string{"a"}}, nil},
		{VerifierConfig{}, []string{"issuer", "audience"}},
		{VerifierConfig{Issuer: "i", Audience: []string{"a", ""}, Algorithms: []string{"none"}, Leeway: -1}, []string{"audience", "algorithms", "leeway"}},
		{JWKSConfig{MaxStale: -1}, nil},
		{JWKSConfig{TTL: -1, MinRefresh: -1}, []string{"ttl", "min_refresh"}},
		{ClientConfig{TokenURL: "https://id.example/token", ClientID: "c", ClientSecret: "s", Scopes: []string{"a"}}, nil},
		{ClientConfig{TokenURL: "http://id.example/token", ClientID: "c", ClientSecret: "s", AllowHTTP: true}, nil},
		{ClientConfig{}, []string{"token_url", "client_id", "client_secret"}},
		{ClientConfig{TokenURL: "http://id.example/token", ClientID: "c", ClientSecret: "s", Scopes: []string{"a b", ""}}, []string{"token_url", "scopes"}},
	} {
		err := tc.cfg.Validate()
		if got := fieldsOf(err); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, fields %v, want %v", tc.cfg, err, got, tc.want)
		}
	}
	if err := (VerifierConfig{Leeway: -1}).Validate(); !strings.Contains(err.Error(), "leeway: must not be negative") {
		t.Fatal(err)
	}
	c := testConfig()
	c.Keys = JWKS("https://issuer.example/keys", JWKSConfig{TTL: -time.Second})
	if _, err := NewVerifier(c); err == nil || !strings.Contains(err.Error(), "invalid JWKS configuration: ttl: must not be negative") {
		t.Fatal(err)
	}
}

// The tags follow conf: configurable fields have yaml, json and env keys,
// the secret is marked, and fields set in code are excluded.
func TestConfigTags(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeFor[VerifierConfig](), reflect.TypeFor[JWKSConfig](), reflect.TypeFor[ClientConfig]()} {
		for f := range typ.Fields() {
			yaml, json, env := f.Tag.Get("yaml"), f.Tag.Get("json"), f.Tag.Get("env")
			switch f.Type.Kind() {
			case reflect.Func, reflect.Interface, reflect.Pointer:
				if yaml != "-" || json != "-" || env != "" {
					t.Errorf("%s.%s is configurable", typ.Name(), f.Name)
				}
			default:
				if yaml == "" || yaml != json || env != strings.ToUpper(yaml) {
					t.Errorf("%s.%s: yaml %q json %q env %q", typ.Name(), f.Name, yaml, json, env)
				}
			}
			if (f.Tag.Get("secret") == "true") != (f.Name == "ClientSecret") {
				t.Errorf("%s.%s secret tag", typ.Name(), f.Name)
			}
		}
	}
}
