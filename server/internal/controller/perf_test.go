package controller

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func TestPERF_GzipCompressionAndImmutableAssetCaching(t *testing.T) {
	env := newTestEnv(t, testTailnetOrigin)

	// 1. /api/v1/health compresses when Accept-Encoding: gzip is provided.
	rawClient := &http.Client{
		Transport: &http.Transport{
			DisableCompression: true,
		},
	}
	reqHealth, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/api/v1/health", nil)
	reqHealth.Host = testTailnetHost
	reqHealth.Header.Set("X-Forwarded-Proto", "https")
	reqHealth.Header.Set("Accept-Encoding", "gzip")
	respHealth, err := rawClient.Do(reqHealth)
	if err != nil {
		t.Fatalf("GET /api/v1/health: %v", err)
	}
	defer func() { _ = respHealth.Body.Close() }()
	if respHealth.StatusCode != http.StatusOK {
		t.Fatalf("health status=%d want 200", respHealth.StatusCode)
	}
	if ce := respHealth.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("health Content-Encoding=%q want gzip", ce)
	}
	if vary := respHealth.Header.Get("Vary"); !strings.Contains(vary, "Accept-Encoding") {
		t.Fatalf("health Vary=%q missing Accept-Encoding", vary)
	}
	gzr, err := gzip.NewReader(respHealth.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader(health): %v", err)
	}
	defer func() { _ = gzr.Close() }()
	var healthJSON map[string]any
	if err := json.NewDecoder(gzr).Decode(&healthJSON); err != nil {
		t.Fatalf("decode gzipped health JSON: %v", err)
	}
	if healthJSON["status"] != "ok" {
		t.Fatalf("unexpected health payload: %+v", healthJSON)
	}

	// 2. Accept-Encoding: gzip;q=0 and gzip;q=0.0 must NOT compress.
	for _, ae := range []string{"gzip;q=0", "gzip;q=0.0", "gzip;q=0.000"} {
		reqNoGz, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/api/v1/health", nil)
		reqNoGz.Host = testTailnetHost
		reqNoGz.Header.Set("X-Forwarded-Proto", "https")
		reqNoGz.Header.Set("Accept-Encoding", ae)
		respNoGz, err := rawClient.Do(reqNoGz)
		if err != nil {
			t.Fatalf("GET /api/v1/health %s: %v", ae, err)
		}
		_ = respNoGz.Body.Close()
		if ce := respNoGz.Header.Get("Content-Encoding"); ce != "" {
			t.Fatalf("%s Content-Encoding=%q want empty", ae, ce)
		}
	}

	// 3. GET / (index.html) returns no-cache + gzip, and references hashed /assets/* files.
	reqIndex, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/", nil)
	reqIndex.Host = testTailnetHost
	reqIndex.Header.Set("X-Forwarded-Proto", "https")
	reqIndex.Header.Set("Accept-Encoding", "gzip")
	respIndex, err := rawClient.Do(reqIndex)
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer func() { _ = respIndex.Body.Close() }()
	if respIndex.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d want 200", respIndex.StatusCode)
	}
	if cc := respIndex.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("GET / Cache-Control=%q want no-cache", cc)
	}
	if ce := respIndex.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("GET / Content-Encoding=%q want gzip", ce)
	}
	idxGz, err := gzip.NewReader(respIndex.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader(/): %v", err)
	}
	idxBytes, err := io.ReadAll(idxGz)
	_ = idxGz.Close()
	if err != nil {
		t.Fatalf("read gzipped /: %v", err)
	}
	html := string(idxBytes)

	// Extract hashed /assets/*.js and /assets/*.css paths and verify immutable cache headers + gzip.
	assetRe := regexp.MustCompile(`(/assets/[^"']+\.(?:js|css))`)
	assets := assetRe.FindAllString(html, -1)
	if len(assets) < 2 {
		t.Fatalf("expected hashed js & css assets in index.html, got %v", assets)
	}
	for _, assetPath := range assets {
		reqAsset, _ := http.NewRequest(http.MethodGet, env.srv.URL+assetPath, nil)
		reqAsset.Host = testTailnetHost
		reqAsset.Header.Set("X-Forwarded-Proto", "https")
		reqAsset.Header.Set("Accept-Encoding", "gzip")
		respAsset, err := rawClient.Do(reqAsset)
		if err != nil {
			t.Fatalf("GET %s: %v", assetPath, err)
		}
		if respAsset.StatusCode != http.StatusOK {
			_ = respAsset.Body.Close()
			t.Fatalf("GET %s status=%d want 200", assetPath, respAsset.StatusCode)
		}
		if cc := respAsset.Header.Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
			_ = respAsset.Body.Close()
			t.Fatalf("GET %s Cache-Control=%q want immutable", assetPath, cc)
		}
		if ce := respAsset.Header.Get("Content-Encoding"); ce != "gzip" {
			_ = respAsset.Body.Close()
			t.Fatalf("GET %s Content-Encoding=%q want gzip", assetPath, ce)
		}
		agz, err := gzip.NewReader(respAsset.Body)
		if err != nil {
			_ = respAsset.Body.Close()
			t.Fatalf("gzip.NewReader(%s): %v", assetPath, err)
		}
		bodyBytes, err := io.ReadAll(agz)
		_ = agz.Close()
		_ = respAsset.Body.Close()
		if err != nil || len(bodyBytes) == 0 {
			t.Fatalf("decompressed %s empty or error: err=%v len=%d", assetPath, err, len(bodyBytes))
		}
	}

	// 4. BREACH defense-in-depth: token-issuing /api/v1/session must NOT be gzip-compressed.
	cookie, _, _, _ := env.pairCookieDevice(t, "iPhone-GzipCheck", true)
	reqSess, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/api/v1/session", nil)
	reqSess.Host = testTailnetHost
	reqSess.Header.Set("X-Forwarded-Proto", "https")
	reqSess.Header.Set("Origin", testTailnetOrigin)
	reqSess.Header.Set("Sec-Fetch-Site", "same-origin")
	reqSess.Header.Set("Accept-Encoding", "gzip")
	reqSess.AddCookie(cookie)
	respSess, err := rawClient.Do(reqSess)
	if err != nil {
		t.Fatalf("GET /api/v1/session: %v", err)
	}
	_ = respSess.Body.Close()
	if respSess.StatusCode != http.StatusOK {
		t.Fatalf("session status=%d want 200", respSess.StatusCode)
	}
	if ce := respSess.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("/api/v1/session must bypass gzip (BREACH defense), got Content-Encoding=%q", ce)
	}

	// 5. WebSocket upgrade works cleanly even if client sends Accept-Encoding: gzip.
	wsConn, wsResp, err := env.dialWS(testTailnetHost, "/api/v1/ws", http.Header{
		"Cookie":            {cookie.Name + "=" + cookie.Value},
		"Origin":            {testTailnetOrigin},
		"Sec-Fetch-Site":    {"same-origin"},
		"X-Forwarded-Proto": {"https"},
		"Accept-Encoding":   {"gzip"},
	})
	if wsResp != nil {
		_ = wsResp.Body.Close()
	}
	if err != nil {
		t.Fatalf("WS upgrade with Accept-Encoding: gzip failed: %v", err)
	}
	_ = wsConn.Close()
}

func TestHostAllowlist_CustomTailscalePort8443(t *testing.T) {
	customOrigin := "https://" + testTailnetHost + ":8443"
	env := newTestEnv(t, customOrigin)

	// Matching host:8443 passes allowlist -> 200.
	okResp := env.tailnetReq(t, http.MethodGet, "/api/v1/health", nil, map[string]string{
		"Host":              testTailnetHost + ":8443",
		"X-Forwarded-Proto": "https",
	})
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("custom port :8443 status=%d want 200", okResp.StatusCode)
	}

	// Wrong port (443 / omitted) is rejected -> 403.
	wrongPort := env.tailnetReq(t, http.MethodGet, "/api/v1/health", nil, map[string]string{
		"Host":              testTailnetHost,
		"X-Forwarded-Proto": "https",
	})
	_ = wrongPort.Body.Close()
	if wrongPort.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatched port status=%d want 403", wrongPort.StatusCode)
	}
}
