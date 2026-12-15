//go:build linux

package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

const minPassphrase = 12

// exchangeMain is the child process. It is the only place the OAuth client
// secret is ever decrypted. It prints a one-hour access token and exits.
//
// Hygiene is best effort: secrets we hold sit in mlocked, MADV_DONTDUMP mmap
// buffers outside the Go heap and are zeroed before exit, and the process is
// non-dumpable (no core files, no ptrace attach by other same-user processes).
// age takes the passphrase as a string and net/http buffers the request body,
// so short-lived heap copies remain. Process exit is the boundary that counts.
func exchangeMain(args []string) error {
	fs := flag.NewFlagSet(tailscaleChildArg, flag.ContinueOnError)
	vault := fs.String("vault", "", "age-encrypted OAuth client file")
	tags := fs.String("tags", "", "space-separated tags the token may create keys for")
	if err := fs.Parse(args); err != nil {
		return err
	}
	harden()

	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("a terminal is required for the passphrase: %w", err)
	}
	defer tty.Close()

	plain, err := newSecret(4096)
	if err != nil {
		return err
	}
	defer plain.destroy()

	// Without a vault file the client is asked for on every run and kept only in
	// this process. That suits a client created for one change and revoked after.
	_, statErr := os.Stat(*vault)
	prompted := errors.Is(statErr, os.ErrNotExist)
	switch {
	case prompted:
		fmt.Fprintf(tty, "Paste a Tailscale OAuth client (scopes auth_keys and policy_file, tag %s).\n", *tags)
		if err := promptClient(tty, plain); err != nil {
			return err
		}
	case statErr != nil:
		return statErr
	default:
		pass, err := newSecret(1024)
		if err != nil {
			return err
		}
		defer pass.destroy()
		if err := readTTY(tty, "Passphrase for "+*vault+": ", pass, false); err != nil {
			return err
		}
		if err := decrypt(*vault, pass, plain); err != nil {
			return err
		}
	}

	token, err := exchange(apiBase(), plain.bytes(), scopes, *tags)
	if err != nil {
		if !prompted {
			return fmt.Errorf("%w (if this client was revoked, delete %s and paste a new one)", err, *vault)
		}
		return err
	}
	if prompted {
		store, err := askYes(tty, fmt.Sprintf("Store this client encrypted at %s so later runs need only a passphrase? [y/N]: ", *vault))
		if err != nil {
			return err
		}
		if store {
			if err := enroll(tty, *vault, plain); err != nil {
				return err
			}
		} else {
			fmt.Fprintln(tty, "Not stored. Revoke the client in the Tailscale console when you are done.")
		}
	}
	_, err = fmt.Fprintln(os.Stdout, token)
	return err
}

func harden() {
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
}

// secret is a fixed-size buffer outside the Go heap: the GC never copies it,
// it never reaches swap or a core dump, and destroy zeroes it.
type secret struct {
	buf []byte
	n   int
}

func newSecret(size int) (*secret, error) {
	buf, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("allocate secret buffer: %w", err)
	}
	if err := unix.Mlock(buf); err != nil {
		fmt.Fprintln(os.Stderr, "infra: warning: could not lock secret memory:", err)
	}
	_ = unix.Madvise(buf, unix.MADV_DONTDUMP)
	return &secret{buf: buf}, nil
}

func (s *secret) bytes() []byte { return s.buf[:s.n] }

func (s *secret) write(p []byte) error {
	if s.n+len(p) > len(s.buf) {
		return errors.New("secret too long")
	}
	s.n += copy(s.buf[s.n:], p)
	return nil
}

func (s *secret) writeString(p string) error { return s.write([]byte(p)) }

func (s *secret) destroy() {
	clear(s.buf)
	_ = unix.Munlock(s.buf)
	_ = unix.Munmap(s.buf)
	s.buf, s.n = nil, 0
}

// readTTY reads one line from the terminal into s, byte by byte, with echo off
// unless visible is set.
func readTTY(tty *os.File, prompt string, s *secret, visible bool) error {
	fmt.Fprint(tty, prompt)
	fd := int(tty.Fd())
	if !visible {
		old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			return err
		}
		quiet := *old
		quiet.Lflag &^= unix.ECHO
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
			return err
		}
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
		done := make(chan struct{})
		go func() {
			select {
			case <-sigs:
				_ = unix.IoctlSetTermios(fd, unix.TCSETS, old)
				fmt.Fprintln(tty)
				os.Exit(130)
			case <-done:
			}
		}()
		defer func() {
			close(done)
			signal.Stop(sigs)
			_ = unix.IoctlSetTermios(fd, unix.TCSETS, old)
			fmt.Fprintln(tty)
		}()
	}
	var b [1]byte
	for {
		if _, err := tty.Read(b[:]); err != nil {
			b[0] = 0
			return err
		}
		if b[0] == '\n' || b[0] == '\r' {
			b[0] = 0
			return nil
		}
		if err := s.write(b[:]); err != nil {
			b[0] = 0
			return err
		}
	}
}

// The vault plaintext is "<client id>\n<client secret>".
func promptClient(tty *os.File, plain *secret) error {
	if err := readTTY(tty, "Tailscale OAuth client ID: ", plain, true); err != nil {
		return err
	}
	if plain.n == 0 {
		return errors.New("empty client ID")
	}
	if err := plain.writeString("\n"); err != nil {
		return err
	}
	start := plain.n
	if err := readTTY(tty, "Tailscale OAuth client secret: ", plain, false); err != nil {
		return err
	}
	if !bytes.HasPrefix(plain.bytes()[start:], []byte("tskey-client-")) {
		return errors.New("that is not an OAuth client secret (tskey-client-...)")
	}
	return nil
}

func askYes(tty *os.File, prompt string) (bool, error) {
	answer, err := newSecret(64)
	if err != nil {
		return false, err
	}
	defer answer.destroy()
	if err := readTTY(tty, prompt, answer, true); err != nil {
		return false, err
	}
	return isYes(answer.bytes()), nil
}

func splitClient(plain []byte) (id, secret []byte, err error) {
	id, secret, ok := bytes.Cut(plain, []byte("\n"))
	if !ok || len(id) == 0 || len(secret) == 0 {
		return nil, nil, errors.New("vault content is not <client id>\\n<client secret>")
	}
	return id, secret, nil
}

func enroll(tty *os.File, path string, plain *secret) error {
	pass, err := newSecret(1024)
	if err != nil {
		return err
	}
	defer pass.destroy()
	again, err := newSecret(1024)
	if err != nil {
		return err
	}
	defer again.destroy()

	if err := readTTY(tty, fmt.Sprintf("New passphrase to encrypt it (at least %d characters): ", minPassphrase), pass, false); err != nil {
		return err
	}
	if pass.n < minPassphrase {
		return fmt.Errorf("passphrase shorter than %d characters; nothing was stored", minPassphrase)
	}
	if err := readTTY(tty, "Repeat passphrase: ", again, false); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(pass.bytes(), again.bytes()) != 1 {
		return errors.New("passphrases differ; nothing was stored")
	}
	if err := seal(path, pass, plain.bytes()); err != nil {
		return err
	}
	fmt.Fprintf(tty, "Stored the OAuth client at %s.\n", path)
	return nil
}

func seal(path string, pass *secret, plain []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	recipient, err := age.NewScryptRecipient(string(pass.bytes()))
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tailscale-oauth-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	w, err := age.Encrypt(tmp, recipient)
	if err == nil {
		_, err = w.Write(plain)
	}
	if err == nil {
		err = w.Close()
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return os.Rename(tmp.Name(), path)
}

func decrypt(path string, pass *secret, out *secret) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	identity, err := age.NewScryptIdentity(string(pass.bytes()))
	if err != nil {
		return err
	}
	r, err := age.Decrypt(f, identity)
	if err != nil {
		return fmt.Errorf("decrypt %s (wrong passphrase?): %w", path, err)
	}
	for {
		if out.n == len(out.buf) {
			return errors.New("vault content too large")
		}
		n, err := r.Read(out.buf[out.n:])
		out.n += n
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("decrypt %s: %w", path, err)
		}
	}
	_, _, err = splitClient(out.bytes())
	return err
}

// exchange trades the OAuth client for an access token narrowed to scopes and tags.
func exchange(base string, plain []byte, scopes, tags string) (string, error) {
	id, clientSecret, err := splitClient(plain)
	if err != nil {
		return "", err
	}
	body, err := newSecret(4096)
	if err != nil {
		return "", err
	}
	defer body.destroy()
	for _, part := range []struct {
		key   string
		value []byte
	}{
		{"grant_type", []byte("client_credentials")},
		{"client_id", id},
		{"client_secret", clientSecret},
		{"scope", []byte(scopes)},
		{"tags", []byte(tags)},
	} {
		if body.n > 0 {
			if err := body.writeString("&"); err != nil {
				return "", err
			}
		}
		if err := body.writeString(part.key + "="); err != nil {
			return "", err
		}
		if err := formEncode(body, part.value); err != nil {
			return "", err
		}
	}

	req, err := http.NewRequest(http.MethodPost, base+"/api/v2/oauth/token", bytes.NewReader(body.bytes()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("OAuth token request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("OAuth token request: %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || tok.AccessToken == "" {
		return "", fmt.Errorf("OAuth token request: unexpected response: %v", err)
	}
	return tok.AccessToken, nil
}

// formEncode percent-encodes p straight into s, so no encoded copy lands on the heap.
func formEncode(s *secret, p []byte) error {
	const hex = "0123456789ABCDEF"
	for _, c := range p {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~':
			if err := s.write([]byte{c}); err != nil {
				return err
			}
		case c == ' ':
			if err := s.write([]byte{'+'}); err != nil {
				return err
			}
		default:
			if err := s.write([]byte{'%', hex[c>>4], hex[c&15]}); err != nil {
				return err
			}
		}
	}
	return nil
}
