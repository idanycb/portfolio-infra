package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/term"
)

var cReset, cBold, cDim, cRed, cGreen, cYellow, cCyan string

func init() {
	if term.IsTerminal(int(os.Stderr.Fd())) && os.Getenv("NO_COLOR") == "" {
		cReset, cBold, cDim = "\033[0m", "\033[1m", "\033[2m"
		cRed, cGreen, cYellow, cCyan = "\033[31m", "\033[32m", "\033[33m", "\033[36m"
	}
}

// quiet hides progress (log, info, ok) while a command reports its own results.
var quiet bool

func logf(format string, a ...any) {
	if quiet {
		return
	}
	fmt.Fprintf(os.Stderr, "%s==>%s %s\n", cBold+cCyan, cReset, fmt.Sprintf(format, a...))
}
func infof(format string, a ...any) {
	if quiet {
		return
	}
	fmt.Fprintf(os.Stderr, "    %s%s%s\n", cDim, fmt.Sprintf(format, a...), cReset)
}
func okf(format string, a ...any) {
	if quiet {
		return
	}
	fmt.Fprintf(os.Stderr, "%s[ok]%s %s\n", cGreen, cReset, fmt.Sprintf(format, a...))
}
func warnf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s[warn]%s %s\n", cYellow, cReset, fmt.Sprintf(format, a...))
}
func errorf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s[error]%s %s\n", cRed, cReset, fmt.Sprintf(format, a...))
}

// stdinIsTerminal is a variable so tests can pose as a terminal.
var stdinIsTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// confirm makes the user type word unless auto is set.
func confirm(word, prompt string, auto bool) error {
	if auto {
		warnf("Auto-approved: %s", prompt)
		return nil
	}
	if !stdinIsTerminal() {
		return errors.New("no terminal to confirm on. Re-run with -y to auto-approve")
	}
	fmt.Fprintf(os.Stderr, "%s%s%s Type %s%s%s to continue: ", cBold, prompt, cReset, cBold, word, cReset)
	reply, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if got := strings.TrimSpace(reply); got != word {
		if err != nil {
			return fmt.Errorf("aborted: reading the reply failed after %q: %v", got, err)
		}
		return fmt.Errorf("aborted: got %q, not %q", got, word)
	}
	return nil
}

func requireCmd(names ...string) error {
	for _, n := range names {
		if _, err := exec.LookPath(n); err != nil {
			return fmt.Errorf("'%s' is not installed or not on PATH", n)
		}
	}
	return nil
}

// runAttached runs a command on this terminal.
func runAttached(cmd *exec.Cmd) error {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// output runs cmd and returns its stdout. A failure carries the trimmed stderr.
func output(cmd *exec.Cmd) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return stdout.String(), fmt.Errorf("%s: %w: %s", cmd.Args[0], err, lastLines(msg, 5))
		}
		return stdout.String(), fmt.Errorf("%s: %w", cmd.Args[0], err)
	}
	return stdout.String(), nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// envWith returns the current environment with kv pairs replacing any existing keys.
func envWith(base []string, kv ...string) []string {
	drop := map[string]bool{}
	for _, p := range kv {
		k, _, _ := strings.Cut(p, "=")
		drop[k] = true
	}
	out := make([]string, 0, len(base)+len(kv))
	for _, p := range base {
		k, _, _ := strings.Cut(p, "=")
		if !drop[k] {
			out = append(out, p)
		}
	}
	return append(out, kv...)
}
