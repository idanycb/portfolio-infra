package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The Worker artifact contract between an app repo and the central workflow.
//
// The app's folder (the repo root, or `path` in the catalog) holds wrangler.jsonc with the catalog's Worker name, a `main` Worker source
// (none if the catalog says assets_only), assets.directory "./out", workers_dev false, and no route, routes or build. The Go command owns
// domains (infra app-add), and a `build.command` would run app code next to the deploy token.
// The build job packs only what `wrangler deploy` needs and the deploy job checks the same rules
// again after it unpacks, because the tarball crossed a job boundary.

const wranglerFile = "wrangler.jsonc"

// forbiddenWranglerKeys are top-level keys the deploy must not honor.
var forbiddenWranglerKeys = []string{"route", "routes", "build", "site"}

// implicitWranglerFiles are files wrangler reads on its own and that could change what it deploys.
var implicitWranglerFiles = []string{"wrangler.toml", "wrangler.json", ".wrangler", ".dev.vars", ".env"}

// artifactForbiddenNames may not appear as any path segment in the artifact. npm, yarn and pnpm read
// them from the working directory, so they could redirect the registry or supply a local wrangler.
var artifactForbiddenNames = []string{".npmrc", ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs", "node_modules"}

// forbiddenSegment returns the forbidden name that rel (slash separated) contains as a path segment, or "".
func forbiddenSegment(rel string) string {
	for _, seg := range strings.Split(rel, "/") {
		for _, f := range artifactForbiddenNames {
			if strings.EqualFold(seg, f) {
				return f
			}
		}
	}
	return ""
}

// checkArtifactTree walks an unpacked artifact and rejects forbidden names, symlinks and special files.
func checkArtifactTree(dir string) error {
	var problems []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch f := forbiddenSegment(rel); {
		case f != "":
			problems = append(problems, fmt.Sprintf("%s contains %s, which npm would read", rel, f))
		case d.Type()&fs.ModeSymlink != 0:
			problems = append(problems, rel+" is a symlink")
		case !d.IsDir() && !d.Type().IsRegular():
			problems = append(problems, rel+" is not a regular file")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("the artifact fails the content rules:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}

// lockfiles are copied when present. The deploy job installs nothing, so they are for the record.
var lockfiles = []string{"pnpm-lock.yaml", "package-lock.json", "yarn.lock"}

// jsoncToJSON drops comments and trailing commas, the two things JSONC adds to JSON.
func jsoncToJSON(b []byte) []byte {
	out := make([]byte, 0, len(b))
	inString, escaped := false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inString {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			inString = true
			out = append(out, c)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			out = append(out, '\n')
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end < 0 {
				return append(out, b[i:]...) // unterminated: leave it for the JSON parser to reject
			}
			i += 2 + end + 1
			out = append(out, ' ')
		case c == '}' || c == ']':
			j := len(out) - 1
			for j >= 0 && (out[j] == ' ' || out[j] == '\t' || out[j] == '\n' || out[j] == '\r') {
				j--
			}
			if j >= 0 && out[j] == ',' {
				out[j] = ' '
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// rawString decodes m[k] as a JSON string. A missing key is "" and ok, a non-string is not ok.
func rawString(m map[string]json.RawMessage, k string) (s string, ok bool) {
	raw, present := m[k]
	if !present {
		return "", true
	}
	if err := json.Unmarshal(raw, &s); err != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", false
	}
	return s, true
}

// caseVariants reports keys that equal a wanted key ignoring case but not exactly.
func caseVariants(m map[string]json.RawMessage, prefix string, want []string) []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		for _, w := range want {
			if k != w && strings.EqualFold(k, w) {
				out = append(out, fmt.Sprintf("%q is not %q: wrangler reads keys case-sensitively", prefix+k, prefix+w))
			}
		}
	}
	return out
}

// checkWrangler reads dir/wrangler.jsonc and returns its cleaned `main` path, "" for an assets-only app.
func checkWrangler(a app, dir string) (main string, err error) {
	raw, err := os.ReadFile(filepath.Join(dir, wranglerFile))
	if err != nil {
		return "", fmt.Errorf("the app needs a %s in its folder: %w", wranglerFile, err)
	}
	clean := jsoncToJSON(raw)
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(clean, &keys); err != nil {
		return "", fmt.Errorf("%s is not valid JSONC: %w", wranglerFile, err)
	}
	var problems []string
	// Wrangler reads keys case-sensitively and Go's struct decoding does not, so read the exact keys
	// and flag near-misses, which the check would otherwise see and wrangler would ignore.
	problems = append(problems, caseVariants(keys, "", append([]string{"name", "main", "workers_dev", "assets"}, forbiddenWranglerKeys...))...)

	name, ok := rawString(keys, "name")
	if !ok {
		problems = append(problems, `"name" must be a string`)
	}
	if name != a.Worker {
		problems = append(problems, fmt.Sprintf("name is %q but the catalog's Worker for %s is %q", name, a.Name, a.Worker))
	}
	for _, k := range forbiddenWranglerKeys {
		if _, ok := keys[k]; ok {
			problems = append(problems, fmt.Sprintf("%q must not be set: infra app-add owns domains and routes, and the deploy runs no build command", k))
		}
	}
	if v, ok := keys["workers_dev"]; !ok || string(bytes.TrimSpace(v)) != "false" {
		problems = append(problems, `"workers_dev" must be false`)
	}
	var assets map[string]json.RawMessage
	if raw, ok := keys["assets"]; ok {
		if err := json.Unmarshal(raw, &assets); err != nil || assets == nil {
			problems = append(problems, `"assets" must be an object`)
			assets = nil
		}
	}
	problems = append(problems, caseVariants(assets, "assets.", []string{"directory"})...)
	dirName, ok := rawString(assets, "directory")
	if !ok {
		problems = append(problems, `"assets.directory" must be a string`)
	}
	if d := path.Clean(dirName); dirName == "" || d != "out" {
		problems = append(problems, fmt.Sprintf(`"assets.directory" must be "./out", got %q`, dirName))
	}
	mainName, ok := rawString(keys, "main")
	if !ok {
		problems = append(problems, `"main" must be a string`)
	}
	main = path.Clean(mainName)
	switch {
	case a.AssetsOnly:
		if _, set := keys["main"]; set {
			problems = append(problems, fmt.Sprintf(`"main" must not be set: %s/%s.yaml says assets_only, so no Worker code is deployed`, appsDir, a.Name))
		}
		main = ""
	case mainName == "":
		problems = append(problems, `"main" must name the Worker source`)
	case path.IsAbs(main) || main == ".." || strings.HasPrefix(main, "../"):
		problems = append(problems, fmt.Sprintf(`"main" %q must stay inside the repo`, mainName))
	case hiddenOrModules(main):
		problems = append(problems, fmt.Sprintf(`"main" %q must not sit under a dot-name or node_modules`, mainName))
	default:
		if fi, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(main))); err != nil || !fi.Mode().IsRegular() {
			problems = append(problems, fmt.Sprintf(`"main" %q is not a file in the app repo`, mainName))
		}
	}
	for _, f := range implicitWranglerFiles {
		if _, err := os.Lstat(filepath.Join(dir, f)); err == nil {
			problems = append(problems, f+" is present, and wrangler would read it")
		}
	}
	if len(problems) > 0 {
		return "", fmt.Errorf("%s fails the app contract:\n  %s", wranglerFile, strings.Join(problems, "\n  "))
	}
	return main, nil
}

// hiddenOrModules reports a cleaned path with a segment that starts with "." or is node_modules.
func hiddenOrModules(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if strings.HasPrefix(seg, ".") || seg == "node_modules" {
			return true
		}
	}
	return false
}

func findAppArg(name string) (app, error) {
	cat, _, err := loadCatalogForConfig()
	if err != nil {
		return app{}, err
	}
	return cat.find(name)
}

// cmdWranglerCheck: infra wrangler-check APP DIR
func cmdWranglerCheck(o opts) error {
	if len(o.args) != 2 {
		return errors.New("usage: infra wrangler-check APP DIR")
	}
	a, err := findAppArg(o.args[0])
	if err != nil {
		return err
	}
	if _, err := checkWrangler(a, o.args[1]); err != nil {
		return err
	}
	if err := checkArtifactTree(o.args[1]); err != nil {
		return err
	}
	okf("%s follows the app contract for Worker %s.", wranglerFile, a.Worker)
	return nil
}

// cmdAppPack: infra app-pack APP DIR OUT.tar.gz
func cmdAppPack(o opts) error {
	if len(o.args) != 3 {
		return errors.New("usage: infra app-pack APP DIR OUT.tar.gz")
	}
	a, err := findAppArg(o.args[0])
	if err != nil {
		return err
	}
	dir, err := a.dirIn(o.args[1])
	if err != nil {
		return err
	}
	files, err := packApp(a, dir, o.args[2])
	if err != nil {
		return err
	}
	okf("Packed %d file(s) into %s.", files, o.args[2])
	return nil
}

// packApp writes the artifact tarball of the app in folder dir and returns how many files it holds. It holds, and only holds:
//
//	wrangler.jsonc, package.json, the lockfile (any of lockfiles), out/, and the Worker source
//
// The Worker source is the top-level entry of wrangler.jsonc's `main` (src/ for src/worker.ts, or the file itself);
// an assets-only app has none.
// The deploy job installs no dependencies, so a Worker that imports packages must vendor them under that entry.
func packApp(a app, dir, outFile string) (int, error) {
	main, err := checkWrangler(a, dir)
	if err != nil {
		return 0, err
	}
	roots := []string{wranglerFile, "package.json", "out"}
	if main != "" {
		roots = append(roots, strings.SplitN(main, "/", 2)[0])
	}
	for _, l := range lockfiles {
		if _, err := os.Lstat(filepath.Join(dir, l)); err == nil {
			roots = append(roots, l)
		}
	}
	var names []string
	seen := map[string]bool{}
	for _, r := range roots {
		if seen[r] {
			continue
		}
		seen[r] = true
		err := filepath.WalkDir(filepath.Join(dir, r), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			switch {
			case d.Type()&fs.ModeSymlink != 0:
				return fmt.Errorf("%s is a symlink, which the artifact does not carry", p)
			case d.IsDir():
				return nil
			case !d.Type().IsRegular():
				return fmt.Errorf("%s is not a regular file", p)
			}
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			names = append(names, filepath.ToSlash(rel))
			return nil
		})
		if err != nil {
			return 0, fmt.Errorf("pack %s: %w", r, err)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		if f := forbiddenSegment(n); f != "" {
			return 0, fmt.Errorf("pack: %s contains %s, which npm would read at deploy", n, f)
		}
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(n)))
		if err != nil {
			return 0, err
		}
		mode := int64(0o644)
		if fi, err := os.Stat(filepath.Join(dir, filepath.FromSlash(n))); err == nil && fi.Mode()&0o111 != 0 {
			mode = 0o755
		}
		// A fixed time and owner keep the tarball a function of the files, not of the build machine.
		hdr := &tar.Header{Name: n, Mode: mode, Size: int64(len(b)), ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			return 0, err
		}
		if _, err := tw.Write(b); err != nil {
			return 0, err
		}
	}
	if err := tw.Close(); err != nil {
		return 0, err
	}
	if err := gz.Close(); err != nil {
		return 0, err
	}
	if err := os.WriteFile(outFile, buf.Bytes(), 0o644); err != nil {
		return 0, err
	}
	return len(names), nil
}
