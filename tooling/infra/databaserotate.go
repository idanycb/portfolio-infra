package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	databaseStackName = "database"
	databaseUser      = "findoc"
	databaseEnv       = "prod"
	databaseFolder    = "/findoc"
)

var (
	databasePoll = 10 * time.Second
	databaseWait = 10 * time.Minute
	ordsRetry    = 15 * time.Second
	ordsWait     = 3 * time.Minute
	ordsClient   = &http.Client{Timeout: 60 * time.Second}
)

const ordsLogins = 5

const databaseUserSQL = `declare
  n number;
begin
  select count(*) into n from dba_profiles where profile = 'FINDOC_APP';
  if n = 0 then
    execute immediate 'create profile findoc_app limit password_life_time unlimited password_rollover_time 2/24 failed_login_attempts unlimited';
  end if;
  select count(*) into n from dba_users where username = 'FINDOC';
  if n = 0 then
    execute immediate 'create user findoc identified by "' || :password || '" profile findoc_app quota unlimited on data';
    execute immediate 'grant create session, create table to findoc';
  else
    execute immediate 'alter user findoc identified by "' || :password || '"';
  end if;
end;`

type databaseStack struct {
	ID, ORDS, JDBC string
	Allowed        []string
}

func parseDatabaseStack(outs map[string]tfOutput) (s databaseStack, err error) {
	for name, to := range map[string]*string{"database_id": &s.ID, "ords_url": &s.ORDS, "jdbc_url": &s.JDBC} {
		if *to, err = outputString(outs, name); err != nil {
			return s, err
		}
	}
	if !strings.HasPrefix(s.ORDS, "https://") {
		return s, errors.New("ords_url is not an https URL")
	}
	json.Unmarshal(outs["allowed_networks"].Value, &s.Allowed)
	if len(s.Allowed) == 0 {
		return s, errors.New("no allowed_networks output")
	}
	return s, nil
}

func cmdDatabaseRotate(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	if inCI() {
		return errors.New("refusing to run in CI: the database password is rotated from the laptop")
	}
	if err := requireCmd("oci", "infisical"); err != nil {
		return err
	}

	project, api, err := infisicalProject()
	if err != nil {
		return err
	}
	inf, err := infisicalLogin(api)
	if err != nil {
		return err
	}
	folder, err := openSecretFolder(inf, project, databaseEnv, databaseFolder)
	if err != nil {
		return err
	}
	s, err := findStack(o.cloud, databaseStackName)
	if err != nil {
		return err
	}
	outs, err := stackOutputs(o, databaseStackName)
	if err != nil {
		return fmt.Errorf("could not read the %s stack outputs. Is the stack applied? %w", databaseStackName, err)
	}
	stack, err := parseDatabaseStack(outs)
	if err != nil {
		return fmt.Errorf("the %s stack outputs are incomplete. Is the stack applied? %w", databaseStackName, err)
	}
	oci, err := o.authFor(s)
	if err != nil {
		return err
	}
	d, err := getDatabase(oci, stack.ID)
	if err != nil {
		return err
	}
	if d.State != "AVAILABLE" {
		return fmt.Errorf("the database is %s, not AVAILABLE. A free database stops after 7 idle days; start it in the OCI console", d.State)
	}
	ip, err := laptopIPv4()
	if err != nil {
		return err
	}
	if err := confirm("rotate", fmt.Sprintf("Set a new password for database user %s and store it in Infisical (%s, %s, %s)? This laptop (%s) can reach the database while it runs.",
		databaseUser, project, databaseEnv, databaseFolder, ip), o.yes); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return rotateDatabase(ctx, oci, stack, folder, ip.String())
}

func rotateDatabase(ctx context.Context, oci *OCI, stack databaseStack, folder secretFolder, ip string) (err error) {
	defer func() {
		logf("Closing the access list again")
		cerr := waitDatabase(context.Background(), oci, stack.ID, func(database) bool { return true })
		if cerr == nil {
			cerr = setAccessList(context.Background(), oci, stack.ID, stack.Allowed, ip, false)
		}
		if cerr != nil {
			err = errors.Join(err, fmt.Errorf("%s may still be on the database's access list. Run infra plan database and infra apply database to remove it: %w", ip, cerr))
		}
	}()
	logf("Opening the database's access list to %s", ip)
	if err := setAccessList(ctx, oci, stack.ID, append(slices.Clone(stack.Allowed), ip), ip, true); err != nil {
		return err
	}

	logf("Setting a new throwaway ADMIN password")
	admin, err := newDatabasePassword()
	if err != nil {
		return err
	}
	if err := updateDatabase(oci, map[string]any{"autonomousDatabaseId": stack.ID, "adminPassword": admin}); err != nil {
		return fmt.Errorf("set the ADMIN password: %w", err)
	}
	if err := waitDatabase(ctx, oci, stack.ID, func(database) bool { return true }); err != nil {
		return err
	}

	logf("Setting the new password of %s", databaseUser)
	password, err := newDatabasePassword()
	if err != nil {
		return err
	}
	if err := runDatabaseSQL(ctx, stack.ORDS, admin, databaseUserSQL, map[string]string{"password": password}); err != nil {
		return err
	}
	if err := folder.put(map[string]string{"ORACLE_URL": stack.JDBC, "ORACLE_USER": databaseUser, "ORACLE_PASSWORD": password}); err != nil {
		return fmt.Errorf("the database has a new password, but Infisical doesn't. Run infra database-rotate again within two hours, while the old one still works: %w", err)
	}
	okf("Rotated: ORACLE_URL, ORACLE_USER and ORACLE_PASSWORD in Infisical match the database.")
	infof("The old password stops working in two hours. If the backend is running, restart it before then (through infra tunnel):")
	infof("  kubectl -n findoc annotate externalsecret findoc-backend force-sync=$(date +%%s) --overwrite")
	infof("  kubectl -n findoc rollout restart deployment/findoc-backend    (a few seconds later)")
	return nil
}

func newDatabasePassword() (string, error) {
	const upper, lower, digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"
	const all = upper + lower + digits
	for {
		b := make([]byte, 30)
		for i := range b {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(all))))
			if err != nil {
				return "", err
			}
			b[i] = all[n.Int64()]
		}
		if p := string(b); strings.ContainsAny(p, upper) && strings.ContainsAny(p, lower) && strings.ContainsAny(p, digits) {
			return p, nil
		}
	}
}

type database struct {
	State      string   `json:"lifecycle-state"`
	AccessList []string `json:"whitelisted-ips"`
}

func getDatabase(oci *OCI, id string) (database, error) {
	var r struct{ Data database }
	err := oci.json(&r, "db", "autonomous-database", "get", "--autonomous-database-id", id)
	return r.Data, err
}

func updateDatabase(oci *OCI, change map[string]any) error {
	body, err := json.Marshal(change)
	if err != nil {
		return err
	}
	cmd := oci.cmd("db", "autonomous-database", "update", "--from-json", "file:///dev/stdin", "--force")
	cmd.Stdin = bytes.NewReader(body)
	_, err = output(cmd)
	return err
}

func waitDatabase(ctx context.Context, oci *OCI, id string, done func(database) bool) error {
	deadline := time.Now().Add(databaseWait)
	for {
		if err := sleep(ctx, databasePoll); err != nil {
			return err
		}
		d, err := getDatabase(oci, id)
		if err != nil {
			return err
		}
		if d.State == "AVAILABLE" && done(d) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the database is %s and the change isn't there after %s", d.State, databaseWait)
		}
	}
}

func setAccessList(ctx context.Context, oci *OCI, id string, list []string, ip string, on bool) error {
	if err := updateDatabase(oci, map[string]any{"autonomousDatabaseId": id, "whitelistedIps": list}); err != nil {
		return fmt.Errorf("change the database's access list: %w", err)
	}
	return waitDatabase(ctx, oci, id, func(d database) bool { return slices.Contains(d.AccessList, ip) == on })
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return errors.New("interrupted")
	case <-time.After(d):
		return nil
	}
}

func runDatabaseSQL(ctx context.Context, ords, admin, statement string, binds map[string]string) error {
	type bind struct {
		Name  string `json:"name"`
		Type  string `json:"data_type"`
		Value string `json:"value"`
	}
	body := struct {
		Statement string `json:"statementText"`
		Binds     []bind `json:"binds"`
	}{Statement: statement}
	for name, value := range binds {
		body.Binds = append(body.Binds, bind{name, "VARCHAR2", value})
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}

	deadline := time.Now().Add(ordsWait)
	for logins := 1; ; {
		status, answer, err := postSQL(ctx, strings.TrimRight(ords, "/")+"/admin/_/sql", admin, payload)
		if status == http.StatusOK {
			return sqlResult(answer)
		}
		what := fmt.Sprintf("HTTP %d", status)
		if err != nil {
			what = err.Error()
		}
		if status == http.StatusUnauthorized {
			if logins++; logins > ordsLogins {
				return errors.New("the database keeps refusing the new ADMIN password")
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the database's REST endpoint did not answer: %s", what)
		}
		if err := sleep(ctx, ordsRetry); err != nil {
			return err
		}
	}
}

func postSQL(ctx context.Context, endpoint, admin string, payload []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.SetBasicAuth("ADMIN", admin)
	req.Header.Set("Content-Type", "application/json")
	resp, err := ordsClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, b, nil
}

func sqlResult(answer []byte) error {
	var r struct {
		Items []struct {
			Code    int    `json:"errorCode"`
			Details string `json:"errorDetails"`
		} `json:"items"`
	}
	if err := json.Unmarshal(answer, &r); err != nil || len(r.Items) == 0 {
		return errors.New("the database's REST endpoint sent an unexpected answer")
	}
	for _, i := range r.Items {
		if i.Code != 0 {
			return fmt.Errorf("the database refused the statement: %s", or(i.Details, fmt.Sprintf("ORA-%05d", i.Code)))
		}
	}
	return nil
}

type secretFolder struct {
	inf                    *infisical
	projectID, env, folder string
}

func openSecretFolder(inf *infisical, project, env, folder string) (secretFolder, error) {
	id, err := inf.projectID(project)
	if err != nil {
		return secretFolder{}, err
	}
	q := url.Values{"projectId": {id}, "environment": {env}, "secretPath": {folder}, "viewSecretValue": {"false"}}
	if err := inf.do(fmt.Sprintf("reading %s in %s of project %s (does the folder exist?)", folder, env, project), http.MethodGet, "/api/v4/secrets?"+q.Encode(), nil, nil); err != nil {
		return secretFolder{}, err
	}
	return secretFolder{inf, id, env, folder}, nil
}

func (f secretFolder) put(values map[string]string) error {
	type secret struct {
		Key   string `json:"secretKey"`
		Value string `json:"secretValue"`
	}
	var secrets []secret
	for k, v := range values {
		secrets = append(secrets, secret{k, v})
	}
	var res struct {
		Approval json.RawMessage `json:"approval"`
	}
	if err := f.inf.do("storing the secrets", http.MethodPatch, "/api/v4/secrets/batch", map[string]any{
		"projectId": f.projectID, "environment": f.env, "secretPath": f.folder, "mode": "upsert", "secrets": secrets,
	}, &res); err != nil {
		return err
	}
	if len(res.Approval) > 0 && string(res.Approval) != "null" {
		return errors.New("infisical: the change waits for an approval in the project instead of being stored")
	}
	return nil
}
