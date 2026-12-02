package fortios

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestDownloadBackupRemembersPOST(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte("#config-version=FGVM64-7.6.1\n"))
	}))
	defer srv.Close()
	c, err := NewClient(Options{BaseURL: srv.URL, AuthType: "token", Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := c.DownloadBackup(context.Background(), "global", ""); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{http.MethodGet, http.MethodPost, http.MethodPost}
	if len(methods) != len(want) {
		t.Fatalf("expected %v, got %v", want, methods)
	}
	for i := range want {
		if methods[i] != want[i] {
			t.Fatalf("expected %v, got %v", want, methods)
		}
	}
}
