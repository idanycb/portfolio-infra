package main

import (
	"net/http"
	"strings"
	"testing"
)

// connectorsAPI answers the tunnel's connections with connectors, which is raw JSON.
func connectorsAPI(t *testing.T, connectors string) (*fakeCF, *cfClient) {
	t.Helper()
	f := newFakeCF(t)
	f.handle("GET /accounts/"+testAccount+"/cfd_tunnel/tun-1/connections", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"errors":[],"result":` + connectors + `}`))
	})
	return f, newCFClient(testToken, cfConfig{AccountID: testAccount})
}

func TestSmokeConnectorsPassWhenAllComeFromTheNAT(t *testing.T) {
	f, c := connectorsAPI(t, `[{"id":"a","conns":[{"client_id":"a","origin_ip":"203.0.113.10"},{"client_id":"a","origin_ip":"203.0.113.10"}]},{"id":"b","conns":[{"client_id":"b","origin_ip":"203.0.113.10"}]}]`)
	r := connectorsFromNAT(c, "tun-1", "203.0.113.10")
	if !r.ok || !strings.Contains(strings.Join(r.lines, "\n"), "2 connector(s)") {
		t.Fatalf("%+v", r)
	}
	if !f.called("GET /accounts/" + testAccount + "/cfd_tunnel/tun-1/connections") {
		t.Errorf("calls:\n%s", f.callList())
	}
}

func TestSmokeConnectorsFailOnAForeignIP(t *testing.T) {
	_, c := connectorsAPI(t, `[{"id":"a","conns":[{"client_id":"a","origin_ip":"203.0.113.10"}]},{"id":"x","conns":[{"client_id":"x","origin_ip":"203.0.113.9"}]}]`)
	r := connectorsFromNAT(c, "tun-1", "203.0.113.10")
	out := strings.Join(r.lines, "\n")
	if r.ok || !strings.Contains(out, "connector x connects from 203.0.113.9") || strings.Contains(out, "connector a ") {
		t.Fatalf("%+v", r)
	}
}

func TestSmokeConnectorsWithNoneConnectedPass(t *testing.T) {
	_, c := connectorsAPI(t, `[]`)
	if r := connectorsFromNAT(c, "tun-1", "203.0.113.10"); !r.ok {
		t.Fatalf("%+v", r)
	}
}

func TestSmokeConnectorsFailWhenCloudflareFailsOrTheNATIPIsBad(t *testing.T) {
	_, c := connectorsAPI(t, `[]`)
	if r := connectorsFromNAT(c, "other-tunnel", "203.0.113.10"); r.ok {
		t.Error("a Cloudflare failure passed")
	}
	if r := connectorsFromNAT(c, "tun-1", "not-an-ip"); r.ok {
		t.Error("a bad NAT IP passed")
	}
}

// publicAPI fakes the DNS records, Access apps and service tokens the public path leaves behind.
func publicAPI(t *testing.T) (*fakeCF, *smoke) {
	t.Helper()
	f := newFakeCF(t)
	acct := "/accounts/" + testAccount
	list := func(rows string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"success":true,"errors":[],"result":` + rows + `,"result_info":{"page":1,"total_pages":1}}`))
		}
	}
	f.handle("GET /zones/zone1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") != "echo-smoke.example.com" {
			t.Errorf("record query = %s", r.URL.RawQuery)
		}
		list(`[{"id":"d1","name":"echo-smoke.example.com"}]`)(w, r)
	})
	f.handle("GET "+acct+"/access/apps", list(`[{"id":"a1","name":"smoke-echo-temporary","domain":"echo-smoke.example.com"},{"id":"a2","name":"other","domain":"other.example.com"}]`))
	f.handle("GET "+acct+"/access/service_tokens", list(`[{"id":"t1","name":"smoke-echo-temporary"},{"id":"t2","name":"someone else's"}]`))
	ok := func(w http.ResponseWriter, r *http.Request) { f.reply(w, map[string]string{"id": "x"}) }
	f.handle("DELETE /zones/zone1/dns_records/d1", ok)
	f.handle("DELETE "+acct+"/access/apps/a1", ok)
	f.handle("DELETE "+acct+"/access/service_tokens/t1", ok)
	c := newCFClient(testToken, cfConfig{AccountID: testAccount})
	return f, &smoke{cf: c, host: "echo-smoke.example.com", zoneID: "zone1"}
}

func TestSmokeRemovesOnlyItsOwnLeftoversAndDeletesDNSFirst(t *testing.T) {
	f, s := publicAPI(t)
	if err := s.removeStalePublicResources(); err != nil {
		t.Fatal(err)
	}
	var deletes []string
	for _, c := range strings.Split(f.callList(), "\n") {
		if strings.HasPrefix(c, "DELETE") {
			deletes = append(deletes, c)
		}
	}
	want := "DELETE /zones/zone1/dns_records/d1,DELETE /accounts/" + testAccount + "/access/apps/a1,DELETE /accounts/" + testAccount + "/access/service_tokens/t1"
	if strings.Join(deletes, ",") != want {
		t.Errorf("deletes:\n%s\nwant\n%s", strings.Join(deletes, ","), want)
	}
	f.calls = nil
	s.dnsID, s.appID, s.tokenID = "d1", "a1", "t1"
	if err := s.deletePublicResources(); err != nil {
		t.Fatal(err)
	}
	if got := strings.ReplaceAll(f.callList(), "/accounts/"+testAccount, ""); got != "DELETE /zones/zone1/dns_records/d1\nDELETE /access/apps/a1\nDELETE /access/service_tokens/t1" {
		t.Errorf("order:\n%s", got)
	}
	if s.dnsID != "" || s.appID != "" || s.tokenID != "" {
		t.Error("deleted IDs were not cleared")
	}
}

func TestSmokeKeepsTheIDOfWhatItCouldNotDelete(t *testing.T) {
	f, s := publicAPI(t)
	f.handle("DELETE /accounts/"+testAccount+"/access/apps/a1", func(w http.ResponseWriter, r *http.Request) { f.fail(w, 403, 10000, "Authentication error") })
	s.dnsID, s.appID, s.tokenID = "d1", "a1", "t1"
	if err := s.deletePublicResources(); err == nil {
		t.Fatal("a failed delete was not reported")
	}
	if s.dnsID != "" || s.appID != "a1" || s.tokenID != "" {
		t.Errorf("ids = %q %q %q", s.dnsID, s.appID, s.tokenID)
	}
}

func TestSmokeKeepsAccessWhileTheDNSRecordIsStillThere(t *testing.T) {
	f, s := publicAPI(t)
	f.handle("DELETE /zones/zone1/dns_records/d1", func(w http.ResponseWriter, r *http.Request) { f.fail(w, 500, 10000, "try again") })
	s.dnsID, s.appID, s.tokenID = "d1", "a1", "t1"
	var err error
	out := captureStderr(t, func() { err = s.deletePublicResources() })
	if err == nil {
		t.Fatal("a failed DNS delete was not reported")
	}
	if got := f.callList(); got != "DELETE /zones/zone1/dns_records/d1" {
		t.Errorf("calls after the failed DNS delete:\n%s", got)
	}
	if s.dnsID != "d1" || s.appID != "a1" || s.tokenID != "t1" {
		t.Errorf("ids = %q %q %q", s.dnsID, s.appID, s.tokenID)
	}
	if !strings.Contains(out, "Access still guards it") {
		t.Errorf("warning:\n%s", out)
	}

	// Once the record is gone, the rerun removes the rest.
	f.handle("DELETE /zones/zone1/dns_records/d1", func(w http.ResponseWriter, r *http.Request) { f.reply(w, map[string]string{"id": "d1"}) })
	f.calls = nil
	if err := s.deletePublicResources(); err != nil {
		t.Fatal(err)
	}
	if s.dnsID != "" || s.appID != "" || s.tokenID != "" {
		t.Errorf("ids = %q %q %q", s.dnsID, s.appID, s.tokenID)
	}
}
