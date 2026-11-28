package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestCheckForUpdate_NewerReleaseAndCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name":   "v0.5.0",
			"html_url":   "https://github.com/adedayo/trawl/releases/tag/v0.5.0",
			"draft":      false,
			"prerelease": false,
		})
	}))
	defer srv.Close()

	c := newTestCore(t)
	ctx := context.Background()

	got := c.checkForUpdate(ctx, "v0.4.1", srv.URL, srv.Client())
	if !got.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=true, got %+v", got)
	}
	if got.LatestVersion != "v0.5.0" || got.ReleaseURL != "https://github.com/adedayo/trawl/releases/tag/v0.5.0" {
		t.Fatalf("unexpected UpdateStatus: %+v", got)
	}

	// Second call within TTL must hit the in-memory cache rather than GitHub.
	got2 := c.checkForUpdate(ctx, "v0.4.1", srv.URL, srv.Client())
	if !got2.UpdateAvailable || hits.Load() != 1 {
		t.Fatalf("expected cached hit (hits=%d), got %+v", hits.Load(), got2)
	}
}

func TestCheckForUpdate_SameVersionDevAndDisabled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v0.4.1",
			"html_url": "https://github.com/adedayo/trawl/releases/tag/v0.4.1",
		})
	}))
	defer srv.Close()

	c := newTestCore(t)
	ctx := context.Background()

	if got := c.checkForUpdate(ctx, "v0.4.1", srv.URL, srv.Client()); got.UpdateAvailable {
		t.Fatalf("same version must not advertise update: %+v", got)
	}
	if got := c.checkForUpdate(ctx, "dev", srv.URL, srv.Client()); got.UpdateAvailable {
		t.Fatalf("dev build must not advertise update: %+v", got)
	}

	t.Setenv("TRAWL_DISABLE_UPDATE_CHECK", "1")
	if got := c.checkForUpdate(ctx, "v0.1.0", srv.URL, srv.Client()); got.UpdateAvailable || got.LatestVersion != "" {
		t.Fatalf("disabled check must perform no network lookup: %+v", got)
	}
}
