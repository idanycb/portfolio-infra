package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/term"
)

// OCI is a resolved OCI CLI identity: profile, auth method and region.
type OCI struct {
	ConfigFile, Profile, Auth, Region, Tenancy string
	profile                                    map[string]string // nil when the profile does not exist yet
	askPassphrase                              bool              // API key is encrypted and nothing supplies its passphrase
}

func ociConfigFile() string {
	if f := os.Getenv("OCI_CLI_CONFIG_FILE"); f != "" {
		return f
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".oci", "config")
}

// readProfile returns the keys of [profile] in an OCI config file, or nil if absent.
func readProfile(path, profile string) (map[string]string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out map[string]string
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(line, "[") {
			in = line == "["+profile+"]"
			if in {
				out = map[string]string{}
			}
			continue
		}
		if k, v, ok := strings.Cut(line, "="); in && ok {
			if k = strings.TrimSpace(k); out[k] == "" {
				out[k] = strings.TrimSpace(v)
			}
		}
	}
	return out, sc.Err()
}

// loadOCI resolves an identity without requiring the profile to exist yet; see require.
// The auth method follows the profile: a session token by default, an API key
// only for a profile that has a key and no session.
func loadOCI(profile, region string) (*OCI, error) {
	o := &OCI{ConfigFile: ociConfigFile(), Profile: profile, Auth: "security_token", Region: region}
	p, err := readProfile(o.ConfigFile, profile)
	if err != nil {
		return nil, err
	}
	o.profile = p
	if p != nil {
		o.Tenancy = p["tenancy"]
		o.Region = or(o.Region, p["region"])
		if p["security_token_file"] == "" && p["key_file"] != "" {
			o.Auth = "api_key"
			o.askPassphrase = p["pass_phrase"] == "" && os.Getenv("OCI_CLI_PASSPHRASE") == "" && keyEncrypted(p["key_file"])
		}
	}
	return o, nil
}

// loadSession is loadOCI for Terraform and the cluster, which run only on a
// session. A profile that holds an API key instead is set up wrong.
func loadSession(profile, region string) (*OCI, error) {
	o, err := loadOCI(profile, region)
	if err == nil && o.Auth != "security_token" {
		return nil, fmt.Errorf("profile [%s] holds an API key, but Terraform runs only on a session. Replace it: oci session authenticate --profile-name %s", profile, profile)
	}
	return o, err
}

func keyEncrypted(path string) bool {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, rest)
	}
	b, err := os.ReadFile(path)
	return err == nil && bytes.Contains(b, []byte("ENCRYPTED"))
}

// require checks the profile names a tenancy and region, as every API call needs both.
func (o *OCI) require() error {
	if o.profile == nil {
		return fmt.Errorf("profile [%s] not found in %s", o.Profile, o.ConfigFile)
	}
	if o.Tenancy == "" {
		return fmt.Errorf("no tenancy set for profile [%s]", o.Profile)
	}
	if o.Region == "" {
		return fmt.Errorf("no region set for profile [%s]. Pass -r <region>", o.Profile)
	}
	return nil
}

func (o *OCI) cmd(args ...string) *exec.Cmd {
	base := []string{"--config-file", o.ConfigFile, "--profile", o.Profile, "--auth", o.Auth}
	if o.Region != "" {
		base = append(base, "--region", o.Region)
	}
	cmd := exec.Command("oci", append(base, args...)...)
	cmd.Env = envWith(os.Environ(), "OCI_CLI_AUTH="+o.Auth)
	return cmd
}

// out runs an oci command. An encrypted API key's passphrase is asked for every
// call and handed only to that call: the CLI's own prompt would land in the
// captured stdout, and keeping the passphrase between calls is a cache.
func (o *OCI) out(args ...string) (string, error) {
	cmd := o.cmd(args...)
	if o.askPassphrase {
		if !stdinIsTerminal() {
			return "", fmt.Errorf("the API key of profile [%s] is encrypted and there is no terminal to ask for its passphrase. Switch the profile to a session: oci session authenticate --profile-name %s", o.Profile, o.Profile)
		}
		fmt.Fprintf(os.Stderr, "Passphrase for the [%s] API key (oci %s): ", o.Profile, strings.Join(args[:min(3, len(args))], " "))
		pass, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		cmd.Env = append(cmd.Env, "OCI_CLI_PASSPHRASE="+string(pass))
	}
	return output(cmd)
}

// json runs an oci command and decodes its JSON output.
func (o *OCI) json(into any, args ...string) error {
	out, err := o.out(args...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(out), into); err != nil {
		return fmt.Errorf("oci %s: unexpected output: %w", strings.Join(args[:min(3, len(args))], " "), err)
	}
	return nil
}

// items decodes a list result, which arrives as a plain array or wrapped in items depending on the API.
func items[T any](raw json.RawMessage) ([]T, error) {
	var out []T
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if err := json.Unmarshal(raw, &out); err == nil {
		return out, nil
	}
	var wrapped struct {
		Items []T `json:"items"`
	}
	err := json.Unmarshal(raw, &wrapped)
	return wrapped.Items, err
}

// ensureSession makes sure the session-token profile can call OCI: validate,
// else refresh (possible for 24h), else a browser sign-in.
func (o *OCI) ensureSession() error {
	if err := requireCmd("oci"); err != nil {
		return err
	}
	switch o.Auth {
	case "api_key":
		if o.profile == nil {
			return fmt.Errorf("profile [%s] not found in %s", o.Profile, o.ConfigFile)
		}
		if o.askPassphrase {
			okf("Profile [%s] uses an encrypted API key; its passphrase is asked for every OCI call.", o.Profile)
		} else {
			okf("Profile [%s] uses an API key.", o.Profile)
		}
		return nil
	case "security_token":
	default:
		return fmt.Errorf("unsupported OCI auth %q (use security_token or api_key)", o.Auth)
	}

	if o.profile != nil {
		// stdin is /dev/null so an expired token cannot raise a hidden prompt.
		if _, err := o.out("session", "validate"); err == nil {
			okf("Session for [%s] is valid.", o.Profile)
			return nil
		}
		logf("Session for [%s] expired; trying to refresh.", o.Profile)
		if _, err := o.out("session", "refresh"); err == nil {
			okf("Session for [%s] refreshed.", o.Profile)
			return nil
		}
		warnf("Refresh failed (sessions can only be refreshed for 24h).")
	}

	if !stdinIsTerminal() {
		return errors.New("no terminal for browser sign-in. Rerun from an interactive terminal")
	}
	if o.Region == "" {
		return fmt.Errorf("region unknown for new profile [%s]. Pass -r <region>", o.Profile)
	}
	logf("Opening browser sign-in for [%s] in %s.", o.Profile, o.Region)
	if err := runAttached(exec.Command("oci", "session", "authenticate", "--config-location", o.ConfigFile,
		"--profile-name", o.Profile, "--region", o.Region)); err != nil {
		return err
	}
	okf("Signed in as [%s].", o.Profile)
	fresh, err := loadOCI(o.Profile, o.Region)
	if err != nil {
		return err
	}
	*o = *fresh
	return nil
}

// authFor signs in for a stack and checks the profile is complete.
func (o opts) authFor(s Stack) (*OCI, error) {
	if s.Cloud != "oci" {
		return nil, fmt.Errorf("cloud %q is not implemented yet", s.Cloud)
	}
	oci, err := o.ociFor(s)
	if err != nil {
		return nil, err
	}
	if err := oci.ensureSession(); err != nil {
		return nil, err
	}
	return oci, oci.require()
}

func cmdAuth(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	if o.cloud != "oci" {
		return fmt.Errorf("authentication for %q is not implemented yet", o.cloud)
	}
	oci, err := loadSession(or(o.profile, "TERRAFORM"), o.region)
	if err != nil {
		return err
	}
	return oci.ensureSession()
}
