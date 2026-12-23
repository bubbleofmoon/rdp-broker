//go:build ignore

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	releaseTargetPattern    = regexp.MustCompile(`"([a-zA-Z0-9_]+)/([a-zA-Z0-9_]+)"`)
	releaseAssetListPattern = regexp.MustCompile(`(?m)^  RELEASE_ASSETS: \|-\n((?:    [^\n]+\n)+)`)
	assetTargetPattern      = regexp.MustCompile(`(?i)\brdp-broker-(?:(?:background|client|server)-)?[a-z0-9_]+-[a-z0-9_]+(?:\.exe)?\b`)
	envAssignPattern        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	redirPrefixPattern      = regexp.MustCompile(`^(?:[0-9]+)?(?:>>?|<<?|<&|>&|<>)$`)
	shellFuncDefPattern     = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{`)
)

type logicalLine struct {
	startLine int
	raw       string
	text      string
}

type shellFuncDef struct {
	name      string
	startIdx  int
	endIdx    int
	startLine int
}

func checkUnusedShellFuncs(path string, lines []logicalLine) []string {
	var defs []shellFuncDef
	for i := 0; i < len(lines); i++ {
		m := shellFuncDefPattern.FindStringSubmatch(lines[i].text)
		if m == nil {
			continue
		}
		if hasAllowComment(lines[i].raw, "check:allow-unused-func") {
			continue
		}
		endIdx := i
		for j := i + 1; j < len(lines); j++ {
			if strings.HasPrefix(lines[j].text, "}") {
				endIdx = j
				break
			}
			endIdx = j
		}
		defs = append(defs, shellFuncDef{
			name:      m[1],
			startIdx:  i,
			endIdx:    endIdx,
			startLine: lines[i].startLine,
		})
		i = endIdx
	}
	var errs []string
	for _, def := range defs {
		pat := regexp.MustCompile(`\b` + regexp.QuoteMeta(def.name) + `\b`)
		used := false
		for i, ll := range lines {
			if i >= def.startIdx && i <= def.endIdx {
				continue
			}
			if pat.MatchString(ll.text) {
				used = true
				break
			}
		}
		if !used {
			errs = append(errs, fmt.Sprintf("%s:%d: unused shell helper %q (remove it or annotate # check:allow-unused-func)", path, def.startLine, def.name))
		}
	}
	return errs
}

func checkShellSource(path, src string) []string {
	lines := joinLogicalShellLines(src)
	var errs []string
	errs = append(errs, checkUnusedShellFuncs(path, lines)...)
	for _, ll := range lines {
		allowCurl := strings.Contains(ll.raw, "check:allow-curl-redirect") && hasAllowComment(ll.raw, "check:allow-curl-redirect")
		allowWget := strings.Contains(ll.raw, "check:allow-wget-redirect") && hasAllowComment(ll.raw, "check:allow-wget-redirect")
		cmds := extractShellCommands(ll.text)
		for _, rawCmd := range cmds {
			argv := normalizeCmdArgv(rawCmd)
			if len(argv) == 0 {
				continue
			}
			switch argv[0] {
			case "curl":
				if allowCurl {
					continue
				}
				if reason := validateCurlCommand(argv); reason != "" {
					errs = append(errs, fmt.Sprintf("%s:%d: %s", path, ll.startLine, reason))
				}
			case "wget":
				if allowWget {
					continue
				}
				if reason := validateWgetCommand(argv); reason != "" {
					errs = append(errs, fmt.Sprintf("%s:%d: %s", path, ll.startLine, reason))
				}
			case "python", "python3":
				if strings.Contains(ll.raw, "check:allow-unisolated-python") && hasAllowComment(ll.raw, "check:allow-unisolated-python") {
					continue
				}
				if reason := validatePythonCommand(argv); reason != "" {
					errs = append(errs, fmt.Sprintf("%s:%d: %s", path, ll.startLine, reason))
				}
			case "mktemp":
				if strings.Contains(ll.raw, "check:allow-bare-mktemp") && hasAllowComment(ll.raw, "check:allow-bare-mktemp") {
					continue
				}
				if reason := validateMktempCommand(argv); reason != "" {
					errs = append(errs, fmt.Sprintf("%s:%d: %s", path, ll.startLine, reason))
				}
			}
		}
	}
	return errs
}

func hasAllowComment(raw, marker string) bool {
	re := regexp.MustCompile(`#\s*` + regexp.QuoteMeta(marker) + `\b`)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if c := stripOutsideQuotesCommentIndex(line); c >= 0 {
			if re.MatchString(line[c:]) {
				return true
			}
		}
	}
	return false
}

func joinLogicalShellLines(src string) []logicalLine {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	rawLines := strings.Split(norm, "\n")
	var out []logicalLine
	for i := 0; i < len(rawLines); {
		trimmed := strings.TrimSpace(rawLines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			i++
			continue
		}
		start := i + 1
		var rawBuf strings.Builder
		var textBuf strings.Builder
		for i < len(rawLines) {
			line := rawLines[i]
			if rawBuf.Len() > 0 {
				rawBuf.WriteByte('\n')
			}
			rawBuf.WriteString(line)

			continued := strings.HasSuffix(line, `\`) && !hasTrailingEscapedBackslash(line)
			if continued {
				lineNoSlash := line[:len(line)-1]
				if idx := stripOutsideQuotesCommentIndex(lineNoSlash); idx >= 0 {
					textBuf.WriteString(lineNoSlash[:idx])
					continued = false
				} else {
					textBuf.WriteString(lineNoSlash)
					textBuf.WriteByte(' ')
				}
				i++
				if !continued {
					break
				}
				continue
			}
			if idx := stripOutsideQuotesCommentIndex(line); idx >= 0 {
				textBuf.WriteString(line[:idx])
			} else {
				textBuf.WriteString(line)
			}
			i++
			break
		}
		out = append(out, logicalLine{
			startLine: start,
			raw:       rawBuf.String(),
			text:      textBuf.String(),
		})
	}
	return out
}

func hasTrailingEscapedBackslash(s string) bool {
	count := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		count++
	}
	return count%2 == 0
}

func stripOutsideQuotesCommentIndex(s string) int {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			inDouble = !inDouble
			continue
		}
		if !inDouble && c == '#' {
			if i == 0 || isShellSpace(s[i-1]) || isShellOpStart(s[i-1]) {
				return i
			}
		}
	}
	return -1
}

func isShellSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func isShellOpStart(b byte) bool {
	return b == ';' || b == '|' || b == '&' || b == '(' || b == ')' || b == '{' || b == '}'
}

func extractShellCommands(s string) [][]string {
	var cmds [][]string
	var cur []string
	var nested []string
	var tok strings.Builder
	hasTok := false

	flushTok := func() {
		if hasTok {
			cur = append(cur, tok.String())
			tok.Reset()
			hasTok = false
		}
	}
	flushCmd := func() {
		flushTok()
		if len(cur) > 0 {
			cmds = append(cmds, cur)
			cur = nil
		}
	}

	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(s); {
		c := s[i]
		if escaped {
			tok.WriteByte(c)
			hasTok = true
			escaped = false
			i++
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				tok.WriteByte(c)
			}
			hasTok = true
			i++
			continue
		}
		if c == '\\' {
			escaped = true
			hasTok = true
			i++
			continue
		}
		if c == '$' && i+1 < len(s) && s[i+1] == '(' {
			body, endIdx := scanCommandSub(s, i+2)
			nested = append(nested, body)
			hasTok = true
			i = endIdx
			continue
		}
		if c == '`' {
			endIdx := i + 1
			for endIdx < len(s) {
				if s[endIdx] == '\\' && endIdx+1 < len(s) {
					endIdx += 2
					continue
				}
				if s[endIdx] == '`' {
					break
				}
				endIdx++
			}
			nested = append(nested, s[i+1:endIdx])
			hasTok = true
			if endIdx < len(s) {
				i = endIdx + 1
			} else {
				i = endIdx
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			} else {
				tok.WriteByte(c)
			}
			hasTok = true
			i++
			continue
		}
		switch {
		case c == '\'':
			inSingle = true
			hasTok = true
			i++
		case c == '"':
			inDouble = true
			hasTok = true
			i++
		case isShellSpace(c):
			flushTok()
			i++
		case isShellOpStart(c):
			flushCmd()
			if i+1 < len(s) && ((c == '&' && s[i+1] == '&') || (c == '|' && s[i+1] == '|') || (c == ';' && s[i+1] == ';')) {
				i += 2
			} else {
				i++
			}
		default:
			tok.WriteByte(c)
			hasTok = true
			i++
		}
	}
	flushCmd()

	for _, sub := range nested {
		cmds = append(cmds, extractShellCommands(sub)...)
	}
	return cmds
}

func scanCommandSub(s string, start int) (string, int) {
	depth := 1
	inSingle := false
	inDouble := false
	escaped := false
	i := start
	for i < len(s) && depth > 0 {
		c := s[i]
		if escaped {
			escaped = false
			i++
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if c == '\\' {
			escaped = true
			i++
			continue
		}
		if c == '"' {
			inDouble = !inDouble
			i++
			continue
		}
		if !inDouble {
			switch c {
			case '\'':
				inSingle = true
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					return s[start:i], i + 1
				}
			}
		}
		i++
	}
	return s[start:], len(s)
}

func normalizeCmdArgv(raw []string) []string {
	var cleaned []string
	skipRedirTarget := false
	for _, tok := range raw {
		if skipRedirTarget {
			skipRedirTarget = false
			continue
		}
		if redirPrefixPattern.MatchString(tok) {
			skipRedirTarget = true
			continue
		}
		if isStandaloneRedir(tok) {
			continue
		}
		cleaned = append(cleaned, tok)
	}
	i := 0
	for i < len(cleaned) {
		tok := cleaned[i]
		switch tok {
		case "if", "elif", "then", "else", "do", "while", "until", "!", "time", "command":
			i++
			continue
		}
		if envAssignPattern.MatchString(tok) {
			i++
			continue
		}
		break
	}
	if i >= len(cleaned) {
		return nil
	}
	return cleaned[i:]
}

func isStandaloneRedir(tok string) bool {
	i := 0
	for i < len(tok) && tok[i] >= '0' && tok[i] <= '9' {
		i++
	}
	if i >= len(tok) {
		return false
	}
	return tok[i] == '>' || tok[i] == '<'
}

func validateCurlCommand(argv []string) string {
	if len(argv) < 2 || argv[1] != "-q" {
		return fmt.Sprintf("curl invocation must pass -q as the first argument (got %q)", strings.Join(argv, " "))
	}
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "--" {
			break
		}
		if tok == "--location" || tok == "--location-trusted" ||
			strings.HasPrefix(tok, "--location=") || strings.HasPrefix(tok, "--location-trusted=") {
			return fmt.Sprintf("curl invocation must not follow redirects (%q)", tok)
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 1 {
			if strings.ContainsRune(tok[1:], 'L') {
				return fmt.Sprintf("curl invocation must not include -L in %q", tok)
			}
		}
		if curlFlagTakesValue(tok) {
			i++
		}
	}
	return ""
}

func curlFlagTakesValue(tok string) bool {
	switch tok {
	case "-o", "-D", "-w", "-H", "-A", "-u", "-d", "-F", "-m",
		"--output", "--dump-header", "--write-out", "--header",
		"--user-agent", "--user", "--data", "--form", "--max-time",
		"--proto", "--retry", "--connect-timeout", "--url":
		return true
	default:
		return false
	}
}

func validateWgetCommand(argv []string) string {
	hasHTTPSOnly := false
	hasMaxRedirectZero := false
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "--help" || tok == "-h" || tok == "--version" {
			return ""
		}
		if tok == "--" {
			break
		}
		if tok == "--https-only" || tok == "--https-only=on" {
			hasHTTPSOnly = true
		}
		if tok == "--max-redirect=0" {
			hasMaxRedirectZero = true
		}
		if tok == "--max-redirect" && i+1 < len(argv) && argv[i+1] == "0" {
			hasMaxRedirectZero = true
			i++
		}
	}
	if !hasHTTPSOnly || !hasMaxRedirectZero {
		return fmt.Sprintf("wget invocation must pass --https-only and --max-redirect=0 (got %q)", strings.Join(argv, " "))
	}
	return ""
}

func pythonFlagTakesValue(tok string) bool {
	switch tok {
	case "-W", "-X", "-Q", "--check-hash-based-pycs":
		return true
	default:
		return false
	}
}

func validatePythonCommand(argv []string) string {
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "--help" || tok == "-h" || tok == "--version" || tok == "-V" {
			return ""
		}
		if tok == "--" || tok == "-" || !strings.HasPrefix(tok, "-") {
			break
		}
		if tok == "-I" {
			return ""
		}
		if !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'I') {
			return ""
		}
		if tok == "-c" || tok == "-m" {
			break
		}
		if pythonFlagTakesValue(tok) {
			i++
		}
	}
	return fmt.Sprintf("python invocation must pass -I (isolated mode) to exclude cwd from sys.path (got %q)", strings.Join(argv, " "))
}

func validateMktempCommand(argv []string) string {
	hasParentDir := false
	hasTemplateSlash := false
	pastFlags := false
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if !pastFlags && (tok == "--help" || tok == "--version") {
			return ""
		}
		if !pastFlags && tok == "--" {
			pastFlags = true
			continue
		}
		if !pastFlags && strings.HasPrefix(tok, "-") && len(tok) > 1 {
			if tok == "-p" {
				if i+1 < len(argv) && strings.TrimSpace(argv[i+1]) != "" {
					hasParentDir = true
				}
				i++
				continue
			}
			if strings.HasPrefix(tok, "--tmpdir=") {
				if strings.TrimSpace(strings.TrimPrefix(tok, "--tmpdir=")) != "" {
					hasParentDir = true
				}
				continue
			}
			if tok == "--suffix" {
				i++
			}
			continue
		}
		if strings.ContainsRune(tok, '/') {
			hasTemplateSlash = true
		}
	}
	if hasParentDir || hasTemplateSlash {
		return ""
	}
	return fmt.Sprintf("mktemp invocation must specify an explicit parent directory (-p/--tmpdir= or template with '/') instead of trusting ambient TMPDIR (got %q)", strings.Join(argv, " "))
}

func parseReleaseTargets(yamlSrc string) (map[string]struct{}, error) {
	targets := make(map[string]struct{})
	norm := strings.ReplaceAll(yamlSrc, "\r\n", "\n")
	for _, rawLine := range strings.Split(norm, "\n") {
		line := stripYAMLComment(rawLine)
		if !strings.HasPrefix(strings.TrimSpace(line), "for os_arch in ") {
			continue
		}
		for _, m := range releaseTargetPattern.FindAllStringSubmatch(line, -1) {
			pair := strings.ToLower(m[1] + "/" + m[2])
			targets[pair] = struct{}{}
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no active OS/arch build targets found in release workflow")
	}
	return targets, nil
}

// parseReleaseAssets checks the explicit manifest inventory against the build
// matrix. Installer references are then checked against exact release filenames.
func parseReleaseAssets(yamlSrc string) (map[string]struct{}, error) {
	targets, err := parseReleaseTargets(yamlSrc)
	if err != nil {
		return nil, err
	}
	expected := map[string]struct{}{
		"rdp-broker-background-windows-amd64.exe":    {},
		"rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz": {},
		"rdp-broker-openwrt-25.12-x86_64-apk.tar.gz": {},
		"install.sh":        {},
		"install.ps1":       {},
		"install-server.sh": {},
	}
	for pair := range targets {
		name := "rdp-broker-" + strings.ReplaceAll(pair, "/", "-")
		if strings.HasPrefix(pair, "windows/") {
			name += ".exe"
		}
		expected[name] = struct{}{}
		expected[name+".gz"] = struct{}{}
	}

	norm := strings.ReplaceAll(yamlSrc, "\r\n", "\n")
	match := releaseAssetListPattern.FindStringSubmatch(norm)
	if match == nil {
		return nil, fmt.Errorf("no RELEASE_ASSETS manifest inventory found in release workflow")
	}
	assets := make(map[string]struct{})
	for _, line := range strings.Split(strings.TrimSuffix(match[1], "\n"), "\n") {
		name := strings.TrimPrefix(line, "    ")
		if _, want := expected[name]; !want {
			return nil, fmt.Errorf("unexpected release asset %q in manifest inventory", name)
		}
		if _, dup := assets[name]; dup {
			return nil, fmt.Errorf("duplicate release asset %q in manifest inventory", name)
		}
		assets[name] = struct{}{}
	}
	var missing []string
	for name := range expected {
		if _, found := assets[name]; !found {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("manifest inventory missing release assets: %s", strings.Join(missing, ", "))
	}
	return assets, nil
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			if i == 0 || isShellSpace(line[i-1]) {
				return line[:i]
			}
		}
	}
	return line
}

func checkInstallerReleaseAssets(path, src string, releaseAssets map[string]struct{}) []string {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	var errs []string
	for idx, line := range strings.Split(norm, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(line, "check:allow-release-target") {
			continue
		}
		for _, name := range assetTargetPattern.FindAllString(line, -1) {
			if _, ok := releaseAssets[name]; !ok {
				errs = append(errs, fmt.Sprintf("%s:%d: installer references release asset %q not in release manifest inventory", path, idx+1, name))
			}
		}
	}
	return errs
}

func runChecks(installDir, releaseWorkflow string) error {
	var allErrs []string
	shPaths, err := filepath.Glob(filepath.Join(installDir, "*.sh"))
	if err != nil {
		return err
	}
	sort.Strings(shPaths)
	for _, p := range shPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		allErrs = append(allErrs, checkShellSource(p, string(data))...)
	}

	if releaseWorkflow != "" {
		wfBytes, err := os.ReadFile(releaseWorkflow)
		if err != nil {
			return err
		}
		assets, err := parseReleaseAssets(string(wfBytes))
		if err != nil {
			return fmt.Errorf("%s: %w", releaseWorkflow, err)
		}
		entries, err := os.ReadDir(installDir)
		if err != nil {
			return err
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			p := filepath.Join(installDir, ent.Name())
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			allErrs = append(allErrs, checkInstallerReleaseAssets(p, string(data), assets)...)
		}
	}

	if len(allErrs) > 0 {
		return fmt.Errorf("%s", strings.Join(allErrs, "\n"))
	}
	return nil
}

func runSelfTest() error {
	goodShell := `
helper_used() {
  echo ok
}
cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT INT TERM
helper_used
if has_cmd curl; then
  HTTP_HOP_STATUS="$(curl -q --proto =https -fsSI --retry 3 -D "$hdr" -o /dev/null -w '%{http_code}' "$url")" || rc=$?
  curl -q -l "$url" >/dev/null
elif has_cmd wget; then
  vws="$(wget --help 2>&1 || true)"
  case "$vws" in *--https-only*) ;; *) die "wget missing --https-only; please install curl or GNU wget" ;; esac
  wget -q \
    --https-only \
    --max-redirect=0 \
    -O "$dest" "$url" 2>"$hdr" || rc=$?
fi
python3 -I - <<'PY'
print("ok")
PY
d="$(mktemp -d "$parent/dir.XXXXXX")"
f="$(mktemp -p "$parent" file.XXXXXX")"
`
	if errs := checkShellSource("good.sh", goodShell); len(errs) != 0 {
		return fmt.Errorf("self-test unexpected failure on good shell: %v", errs)
	}

	badShellCases := []struct {
		name string
		src  string
	}{
		{"unused_helper", "unused_helper() {\n  echo dead\n}\necho live\n"},
		{"self_recursive_unused", "dead_rec() {\n  dead_rec\n}\necho live\n"},
		{"bundled_L", `curl -q -fsSL "$url"`},
		{"long_location", `curl -q --location "$url"`},
		{"uppercase_Q", `curl -Q --proto =https "$url"`},
		{"q_not_first", `curl --proto =https -q "$url"`},
		{"curl_with_die_on_line", `curl "$url" || die "download failed"`},
		{"curl_in_subshell_no_q", `out="$(curl -fsS "$url")"`},
		{"wget_missing_max_redirect", `wget -q --https-only "$url"`},
		{"python3_unisolated_stdin", `python3 -`},
		{"python3_unisolated_I_after_stdin", `python3 - -I`},
		{"mktemp_bare", `TMP_DIR="$(mktemp -d)"`},
		{"mktemp_t_flag", `TMP_FILE="$(mktemp -t rdp.XXXXXX)"`},
	}
	for _, tc := range badShellCases {
		if errs := checkShellSource(tc.name+".sh", tc.src); len(errs) == 0 {
			return fmt.Errorf("self-test missed bad shell case %s: %s", tc.name, tc.src)
		}
	}

	wfYAML := `
env:
  RELEASE_ASSETS: |-
    rdp-broker-windows-amd64.exe
    rdp-broker-linux-amd64
    rdp-broker-windows-amd64.exe.gz
    rdp-broker-linux-amd64.gz
    rdp-broker-background-windows-amd64.exe
    rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz
    rdp-broker-openwrt-25.12-x86_64-apk.tar.gz
    install.sh
    install.ps1
    install-server.sh
steps:
  - name: Build
    run: |
      # "windows/arm64" "linux/386" commented out
      for os_arch in "windows/amd64" "linux/amd64"; do
        echo "$os_arch"
      done
`
	targets, err := parseReleaseTargets(wfYAML)
	if err != nil {
		return fmt.Errorf("self-test parseReleaseTargets failed: %w", err)
	}
	if _, commented := targets["windows/arm64"]; commented {
		return fmt.Errorf("self-test counted commented windows/arm64 target as active")
	}
	assets, err := parseReleaseAssets(wfYAML)
	if err != nil {
		return fmt.Errorf("self-test parseReleaseAssets failed: %w", err)
	}
	for _, name := range []string{"rdp-broker-windows-amd64.exe", "rdp-broker-linux-amd64", "rdp-broker-background-windows-amd64.exe"} {
		if errs := checkInstallerReleaseAssets("good.ps1", fmt.Sprintf("$a = %q", name), assets); len(errs) != 0 {
			return fmt.Errorf("self-test unexpected asset mismatch: %v", errs)
		}
	}
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"missing_launcher", strings.Replace(wfYAML, "    rdp-broker-background-windows-amd64.exe\n", "", 1)},
		{"missing_archive", strings.Replace(wfYAML, "    rdp-broker-windows-amd64.exe.gz\n", "", 1)},
		{"missing_ipk", strings.Replace(wfYAML, "    rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz\n", "", 1)},
		{"wrong_apk", strings.Replace(wfYAML, "25.12-x86_64-apk", "25.12-x86_64-ipk", 1)},
		{"extra_asset", strings.Replace(wfYAML, "    install.sh", "    rdp-broker-client-linux-amd64\n    install.sh", 1)},
		{"duplicate_asset", strings.Replace(wfYAML, "    install.sh", "    install.sh\n    install.sh", 1)},
		{"missing_installer", strings.Replace(wfYAML, "    install.ps1\n", "", 1)},
	} {
		if _, err := parseReleaseAssets(tc.src); err == nil {
			return fmt.Errorf("self-test accepted invalid manifest inventory: %s", tc.name)
		}
	}
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"unrecognized_arch", `$a = "rdp-broker-linux-386"`},
		{"commented_target", `$a = "rdp-broker-windows-arm64.exe"`},
		{"second_asset_on_line", `$a = "rdp-broker-windows-amd64.exe"; $b = "rdp-broker-darwin-arm64"`},
		{"legacy_client", `$a = "rdp-broker-client-windows-amd64.exe"`},
		{"legacy_server", `$a = "rdp-broker-server-linux-amd64"`},
		{"background_wrong_os", `$a = "rdp-broker-background-linux-amd64"`},
		{"windows_missing_extension", `$a = "rdp-broker-windows-amd64"`},
		{"windows_background_wrong_arch", `$a = "rdp-broker-background-windows-arm64.exe"`},
		{"linux_extra_extension", `$a = "rdp-broker-linux-amd64.exe"`},
	} {
		if errs := checkInstallerReleaseAssets(tc.name, tc.src, assets); len(errs) == 0 {
			return fmt.Errorf("self-test missed unbuilt asset case %s", tc.name)
		}
	}
	return nil
}

func main() {
	selfTest := flag.Bool("self-test", false, "run built-in self-tests for installer checks")
	installDir := flag.String("install-dir", "", "directory containing installer scripts")
	releaseWorkflow := flag.String("release-workflow", "", "optional release workflow YAML path")
	flag.Parse()

	if *selfTest {
		if err := runSelfTest(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if *installDir == "" {
			return
		}
	}
	if *installDir == "" {
		fmt.Fprintln(os.Stderr, "-install-dir or -self-test is required")
		os.Exit(2)
	}
	if err := runChecks(*installDir, *releaseWorkflow); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
