package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const testLaptopIP = "203.0.113.7"

const fakeDatabaseOCI = `#!/bin/sh
echo "oci $*" >> "$CALLS"
case "$*" in
  *"session validate"*) ;;
  *"os ns get"*) echo ns1 ;;
  *"autonomous-database update"*)
    n=$(( $(cat "$STATE/updates" 2>/dev/null || echo 0) + 1 )); echo $n > "$STATE/updates"
    cat > "$STATE/update-$n"
    if [ -f "$STATE/fail-$n" ]; then echo "ServiceError: IncorrectState" >&2; exit 1; fi
    if grep -q whitelistedIps "$STATE/update-$n"; then sed 's/.*"whitelistedIps":\(\[[^]]*\]\).*/\1/' "$STATE/update-$n" > "$STATE/acl"; fi ;;
  *"autonomous-database get"*)
    echo "{\"data\":{\"lifecycle-state\":\"$(cat "$STATE/lifecycle" 2>/dev/null || echo AVAILABLE)\",\"whitelisted-ips\":$(cat "$STATE/acl" 2>/dev/null || echo '["ocid1.vcn.v;10.10.32.0/19"]')}}" ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

type fakeDatabase struct {
	calls, state string
	logins       []string
	sql          []string
	stored       map[string]string
	refuse       int
	sqlAnswer    string
	storeAnswer  string
	storeStatus  int
	noFolder     bool
}

func databaseRepo(t *testing.T) *fakeDatabase {
	t.Helper()
	f := &fakeDatabase{state: t.TempDir(), sqlAnswer: `{"items":[{"statementId":1,"result":0,"binds":[{"value":"echoed"}]}]}`, storeStatus: 200, storeAnswer: `{"secrets":[{}]}`}
	f.calls = repo(t)
	t.Setenv("STATE", f.state)
	bin := filepath.Dir(f.calls)

	ords := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, _ := r.BasicAuth()
		if r.URL.Path != "/ords/admin/_/sql" || user != "ADMIN" {
			t.Errorf("SQL request to %s as %s", r.URL.Path, user)
		}
		f.logins = append(f.logins, password)
		if len(f.logins) <= f.refuse {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.sql = append(f.sql, string(b))
		io.WriteString(w, f.sqlAnswer)
	}))
	t.Cleanup(ords.Close)
	setVar(t, &ordsClient, ords.Client())

	inf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v2/workspace/my-project":
			io.WriteString(w, `{"id":"proj-1"}`)
		case "GET /api/v4/secrets":
			q := r.URL.Query()
			if f.noFolder || q.Get("projectId") != "proj-1" || q.Get("environment") != "prod" || q.Get("secretPath") != "/findoc" || q.Get("viewSecretValue") != "false" {
				http.Error(w, `{"message":"Folder not found"}`, http.StatusNotFound)
				return
			}
			io.WriteString(w, `{"secrets":[]}`)
		case "PATCH /api/v4/secrets/batch":
			var body struct {
				ProjectID, Environment, SecretPath, Mode string
				Secrets                                  []struct{ SecretKey, SecretValue string }
			}
			json.NewDecoder(r.Body).Decode(&body)
			if body.ProjectID != "proj-1" || body.Environment != "prod" || body.SecretPath != "/findoc" || body.Mode != "upsert" {
				t.Errorf("stored in the wrong place: %+v", body)
			}
			f.stored = map[string]string{}
			for _, s := range body.Secrets {
				f.stored[s.SecretKey] = s.SecretValue
			}
			w.WriteHeader(f.storeStatus)
			io.WriteString(w, f.storeAnswer)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(inf.Close)
	t.Setenv("INFISICAL_API_URL", inf.URL)

	trace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ip="+testLaptopIP+"\n") }))
	t.Cleanup(trace.Close)
	setVar(t, &traceURL, trace.URL)

	files := map[string]string{
		"terraform/stacks/oci/database/versions.tf": "terraform {\n  backend \"oci\" {}\n}\n",
		storeFile:                       "hostAPI: https://infisical.example\nprojectSlug: my-project\n",
		filepath.Join(bin, "oci"):       fakeDatabaseOCI,
		filepath.Join(bin, "infisical"): "#!/bin/sh\necho user-token\n",
		filepath.Join(bin, "terraform"): `#!/bin/sh
echo "terraform $*" >> "$CALLS"
[ "$2" = output ] && echo '{"database_id":{"value":"ocid1.db"},"ords_url":{"value":"` + ords.URL + `/ords/"},"jdbc_url":{"value":"jdbc:oracle:thin:@(tp)"},"allowed_networks":{"value":["ocid1.vcn.v;10.10.32.0/19"]}}'
exit 0
`,
	}
	for path, body := range files {
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	setVar(t, &databasePoll, time.Millisecond)
	setVar(t, &databaseWait, 2*time.Second)
	setVar(t, &ordsRetry, time.Millisecond)
	setVar(t, &ordsWait, 2*time.Second)
	return f
}

func (f *fakeDatabase) updates(t *testing.T) (out []string) {
	t.Helper()
	for n := '1'; ; n++ {
		b, err := os.ReadFile(filepath.Join(f.state, "update-"+string(n)))
		if err != nil {
			return out
		}
		out = append(out, string(b))
	}
}

func (f *fakeDatabase) closed(t *testing.T) {
	t.Helper()
	if acl := strings.TrimSpace(readFile(t, filepath.Join(f.state, "acl"))); acl != `["ocid1.vcn.v;10.10.32.0/19"]` {
		t.Errorf("access list left at %s", acl)
	}
}

func TestDatabaseRotateChangesTheDatabaseThenInfisical(t *testing.T) {
	f := databaseRepo(t)
	f.refuse = 2
	if err := dispatch([]string{"database-rotate", "-y"}); err != nil {
		t.Fatal(err)
	}

	up := f.updates(t)
	if len(up) != 3 || !strings.Contains(up[0], testLaptopIP) || !strings.Contains(up[1], "adminPassword") || strings.Contains(up[2], testLaptopIP) {
		t.Fatalf("want open, ADMIN password, close; got %q", up)
	}
	f.closed(t)

	var admin struct{ AdminPassword string }
	json.Unmarshal([]byte(up[1]), &admin)
	if len(f.logins) != 3 || f.logins[2] != admin.AdminPassword {
		t.Errorf("SQL did not run with the ADMIN password that was just set")
	}
	password := f.stored["ORACLE_PASSWORD"]
	if len(f.sql) != 1 || !strings.Contains(f.sql[0], `"binds":[{"name":"password","data_type":"VARCHAR2","value":"`+password+`"}]`) {
		t.Errorf("the database and Infisical got different passwords")
	}
	if strings.Contains(databaseUserSQL, password) || password == admin.AdminPassword {
		t.Errorf("password reused or in the statement")
	}
	for _, p := range []string{password, admin.AdminPassword} {
		if !regexp.MustCompile(`^[A-Za-z0-9]{30}$`).MatchString(p) {
			t.Errorf("password of %d characters breaks Oracle's rules", len(p))
		}
		if strings.Contains(readFile(t, f.calls), p) {
			t.Error("a password is in a command line")
		}
	}
	if f.stored["ORACLE_URL"] != "jdbc:oracle:thin:@(tp)" || f.stored["ORACLE_USER"] != "findoc" || len(f.stored) != 3 {
		t.Errorf("stored the wrong secrets")
	}
}

func TestDatabaseRotateChangesNothingWhenItCannotFinish(t *testing.T) {
	for name, spoil := range map[string]func(*testing.T, *fakeDatabase){
		"no Infisical folder": func(_ *testing.T, f *fakeDatabase) { f.noFolder = true },
		"stopped database": func(_ *testing.T, f *fakeDatabase) {
			os.WriteFile(filepath.Join(f.state, "lifecycle"), []byte("STOPPED"), 0o644)
		},
		"CI": func(t *testing.T, _ *fakeDatabase) { t.Setenv("CI", "true") },
	} {
		t.Run(name, func(t *testing.T) {
			f := databaseRepo(t)
			spoil(t, f)
			if err := dispatch([]string{"database-rotate", "-y"}); err == nil {
				t.Error("no error")
			}
			if up := f.updates(t); len(up) != 0 {
				t.Errorf("changed the database: %q", up)
			}
		})
	}
	t.Run("not confirmed", func(t *testing.T) {
		f := databaseRepo(t)
		setVar(t, &stdinIsTerminal, func() bool { return false })
		if err := dispatch([]string{"database-rotate"}); err == nil || len(f.updates(t)) != 0 {
			t.Errorf("went ahead without a yes: %v", err)
		}
	})
}

func TestDatabaseRotateAlwaysClosesTheAccessList(t *testing.T) {
	for name, c := range map[string]struct {
		spoil func(*fakeDatabase)
		want  string
	}{
		"ADMIN password refused by OCI": {func(f *fakeDatabase) { os.WriteFile(filepath.Join(f.state, "fail-2"), nil, 0o644) }, "set the ADMIN password"},
		"login keeps failing":           {func(f *fakeDatabase) { f.refuse = 100 }, "keeps refusing"},
		"statement fails": {func(f *fakeDatabase) {
			f.sqlAnswer = `{"items":[{"errorCode":28219,"errorDetails":"ORA-28219: password verification failed","binds":[{"value":"echoed"}]}]}`
		}, "ORA-28219"},
		"Infisical fails":          {func(f *fakeDatabase) { f.storeStatus = 500 }, "Run infra database-rotate again"},
		"Infisical wants approval": {func(f *fakeDatabase) { f.storeAnswer = `{"approval":{"id":"a"}}` }, "waits for an approval"},
	} {
		t.Run(name, func(t *testing.T) {
			f := databaseRepo(t)
			c.spoil(f)
			err := dispatch([]string{"database-rotate", "-y"})
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "echoed") {
				t.Errorf("error: %v", err)
			}
			if len(f.logins) > ordsLogins {
				t.Errorf("%d failed logins could lock ADMIN", len(f.logins))
			}
			f.closed(t)
		})
	}
}

func TestDatabaseRotateSaysWhenTheAccessListStaysOpen(t *testing.T) {
	f := databaseRepo(t)
	os.WriteFile(filepath.Join(f.state, "fail-3"), nil, 0o644)
	if err := dispatch([]string{"database-rotate", "-y"}); err == nil || !strings.Contains(err.Error(), testLaptopIP+" may still be on the database's access list") {
		t.Errorf("error: %v", err)
	}
}
