package tailscale

import "testing"

func TestParseStatusJSON_StripsTrailingDotAndParsesFields(t *testing.T) {
	raw := []byte(`{
		"BackendState": "Running",
		"TailscaleIPs": ["100.64.0.12", "fd7a:115c:a1e0::12"],
		"Self": {
			"HostName": "macbook-pro",
			"DNSName": "macbook-pro.tailnet-abc.ts.net."
		}
	}`)

	info, err := ParseStatusJSON(raw)
	if err != nil {
		t.Fatalf("ParseStatusJSON unexpected error: %v", err)
	}
	if !info.Running {
		t.Fatalf("expected Running=true, got false")
	}
	if info.BackendState != "Running" {
		t.Fatalf("expected BackendState=Running, got %q", info.BackendState)
	}
	if info.HostName != "macbook-pro" {
		t.Fatalf("expected HostName=macbook-pro, got %q", info.HostName)
	}
	if info.DNSName != "macbook-pro.tailnet-abc.ts.net" {
		t.Fatalf("expected trailing dot stripped from DNSName, got %q", info.DNSName)
	}
	if len(info.TailscaleIPs) != 2 || info.TailscaleIPs[0] != "100.64.0.12" {
		t.Fatalf("unexpected TailscaleIPs: %#v", info.TailscaleIPs)
	}
}

func TestParseStatusJSON_StoppedAndInvalid(t *testing.T) {
	raw := []byte(`{
		"BackendState": "Stopped",
		"Self": {"HostName": "mac", "DNSName": "mac.ts.net"}
	}`)
	info, err := ParseStatusJSON(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Running {
		t.Fatalf("expected Running=false when BackendState=Stopped")
	}
	if info.DNSName != "mac.ts.net" {
		t.Fatalf("unexpected DNSName: %q", info.DNSName)
	}

	if _, err := ParseStatusJSON([]byte(`{not-json`)); err == nil {
		t.Fatalf("expected error on invalid JSON")
	}
}

func TestParseServeStatusJSON_ServeAndFunnelDetection(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		listenAddr string
		wantServe  bool
		wantFunnel bool
	}{
		{
			name: "serve active without funnel",
			raw: `{
				"TCP": {"443": {"HTTPS": true}},
				"Web": {
					"mac.tailnet.ts.net:443": {
						"Handlers": {"/": {"Proxy": "http://127.0.0.1:7420"}}
					}
				},
				"AllowFunnel": {"mac.tailnet.ts.net:443": false}
			}`,
			listenAddr: "127.0.0.1:7420",
			wantServe:  true,
			wantFunnel: false,
		},
		{
			name: "SEC-20 funnel active detected",
			raw: `{
				"TCP": {"443": {"HTTPS": true}},
				"Web": {
					"mac.tailnet.ts.net:443": {
						"Handlers": {"/": {"Proxy": "http://127.0.0.1:7420"}}
					}
				},
				"AllowFunnel": {"mac.tailnet.ts.net:443": true}
			}`,
			listenAddr: "127.0.0.1:7420",
			wantServe:  true,
			wantFunnel: true,
		},
		{
			name: "different port not active for pocketd",
			raw: `{
				"Web": {
					"mac.tailnet.ts.net:443": {
						"Handlers": {"/": {"Proxy": "http://127.0.0.1:8080"}}
					}
				}
			}`,
			listenAddr: "127.0.0.1:7420",
			wantServe:  false,
			wantFunnel: false,
		},
		{
			name: "empty listenAddr matches localhost",
			raw: `{
				"Web": {
					"mac.tailnet.ts.net:443": {
						"Handlers": {"/": {"Proxy": "http://127.0.0.1:7420"}}
					}
				}
			}`,
			listenAddr: "",
			wantServe:  true,
			wantFunnel: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serveActive, funnelActive := ParseServeStatusJSON([]byte(tc.raw), tc.listenAddr)
			if serveActive != tc.wantServe {
				t.Fatalf("serveActive = %v, want %v", serveActive, tc.wantServe)
			}
			if funnelActive != tc.wantFunnel {
				t.Fatalf("funnelActive = %v, want %v", funnelActive, tc.wantFunnel)
			}
		})
	}
}

func TestFormatHTTPSURL(t *testing.T) {
	cases := []struct {
		dns  string
		port int
		want string
	}{
		{"box.tail00000.ts.net.", 443, "https://box.tail00000.ts.net"},
		{"box.tail00000.ts.net", 0, "https://box.tail00000.ts.net"},
		{"box.tail00000.ts.net.", 8443, "https://box.tail00000.ts.net:8443"},
		{"", 8443, ""},
	}
	for _, tc := range cases {
		if got := FormatHTTPSURL(tc.dns, tc.port); got != tc.want {
			t.Fatalf("FormatHTTPSURL(%q, %d) = %q, want %q", tc.dns, tc.port, got, tc.want)
		}
	}
}
