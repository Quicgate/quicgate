package engine

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/transip"
)

// A token TransIP no longer accepts must lead to a new login. The library
// keeps a token for a day and, since 1.3, only logs in again on a 401 when that
// status is among the retry codes, which its defaults leave out.
func TestTransIPLogsInAgainWhenTheTokenIsRejected(t *testing.T) {
	logins, rejected := 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v6/auth" {
			logins++
			enc := base64.RawURLEncoding.EncodeToString
			now := time.Now().Unix()
			token := enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
				enc([]byte(fmt.Sprintf(`{"iat":%d,"nbf":%d,"exp":%d}`, now, now, now+3600))) + ".c2ln"
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"token": token})
			return
		}
		if !rejected {
			rejected = true
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"token revoked"}`))
			return
		}
		_, _ = w.Write([]byte(`{"dnsEntries":[{"name":"www","expire":300,"type":"A","content":"192.0.2.1"}]}`))
	}))
	defer srv.Close()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := json.Marshal(map[string]string{
		"login":       "test",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	if err != nil {
		t.Fatal(err)
	}

	e := &Engine{acmeDNS: "transip", acmeDNSConfig: string(cfg)}
	solver, ok := e.dnsSolver().(*certmagic.DNS01Solver)
	if !ok {
		t.Fatal("no DNS-01 solver for a valid transip configuration")
	}
	p, ok := solver.DNSProvider.(*transip.Provider)
	if !ok {
		t.Fatalf("DNS provider is %T, want *transip.Provider", solver.DNSProvider)
	}
	base, err := url.Parse(srv.URL + "/v6/")
	if err != nil {
		t.Fatal(err)
	}
	p.BaseUri = (*transip.ApiBaseUri)(base)
	p.TokenStorage = "memory"

	recs, err := p.GetRecords(context.Background(), "example.com.")
	if err != nil {
		t.Fatalf("records after a rejected token: %v", err)
	}
	if len(recs) != 1 || logins != 2 {
		t.Fatalf("got %d records after %d logins, want 1 record after 2 logins", len(recs), logins)
	}
}
