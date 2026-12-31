// Package redact removes secrets from process arguments before they are stored.
//
// Arguments arrive as one string. Tetragon quotes an argument that contains a
// space but doesn't escape quotes inside it, so the original arguments can't
// always be recovered. When in doubt this package removes too much: the result
// is for people to recognize a command, not to run it again.
package redact

import (
	"math"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	mask     = "***"
	maxInput = 8 << 10
	// MaxLength is the longest result, in characters.
	MaxLength = 200
)

var (
	pemBlock = regexp.MustCompile(`(?s)-----BEGIN .*?(-----END [^-]*-----|$)`)
	urlLike  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)
	// queryLike catches a query string on a URL written without a scheme.
	queryLike = regexp.MustCompile(`\?[^\s"'?]*=[^\s"']*`)
	// queryRest catches the rest of a query string that contains a space.
	queryRest  = regexp.MustCompile(`&[^\s"'=&]+=[^\s"'&]*`)
	authScheme = regexp.MustCompile(`(?i)\b(bearer|basic|token|digest|negotiate)\s+[^\s"']+`)
	// headerLike and sensitivePair match a name that suggests a secret, then
	// its value: up to the end of the line for a header, up to a space
	// otherwise.
	headerLike    = regexp.MustCompile(`(?i)([a-z0-9_.-]*(?:` + sensitiveWords + `)[a-z0-9_.-]*)\s*:\s*[^"'\n]+`)
	sensitivePair = regexp.MustCompile(`(?i)([^\s"'=]*(?:` + sensitiveWords + `)[^\s"'=]*=)(?:"[^"]*"|'[^']*'|[^\s"']*)`)
	// envPair matches NAME=value. Values are always removed, because they are
	// usually environment variables.
	envPair = regexp.MustCompile(`(^|[\s"';&|(])([A-Z_][A-Z0-9_]*=)(?:"[^"]*"|'[^']*'|[^\s"';&|)]+)`)
	// knownToken matches token formats with a fixed prefix.
	knownToken  = regexp.MustCompile(`\b(?:gh[a-z]_|github_pat_|glpat-|npm_|pypi-|xox[a-z]-|sk-|sk_|rk_|pk_|AKIA|ASIA|AIza|ya29\.|eyJ|dop_v1_|hf_|SG\.|shp[a-z]{2}_)[A-Za-z0-9_.=/+-]{6,}`)
	word        = regexp.MustCompile(`[A-Za-z0-9+_=-]{16,}`)
	hexadecimal = regexp.MustCompile(`^(?:[0-9a-f]+|[0-9A-F]+)$`)
)

const sensitiveWords = `token|secret|passw|passphrase|passin|passout|storepass|keypass|pwd|credential|cookie|auth|signature|session|header|private|api-?key|access-?key|bearer|-key|_key`

var sensitiveFlag = regexp.MustCompile(`(?i)(` + sensitiveWords + `|^-+key|^-+pass|data|body|json|form|^-+env$|build-arg|^-+user$|proxy-user)`)

// shortFlags says how a program uses single-letter options: which take a
// value, and which of those values may be secret.
type shortFlags struct {
	value  string
	secret string
}

var programs = map[string]shortFlags{
	"curl":        {value: "AbcCdDeEFhHKmoPQrtTuUwxXyYz", secret: "bdEFHuUx"},
	"wget":        {value: "aBdDeiIloOPQRtTUwX", secret: "eU"},
	"docker":      {value: "aceflmpuvw", secret: "ep"},
	"podman":      {value: "aceflmpuvw", secret: "ep"},
	"mysql":       {value: "DehPpSu", secret: "ep"},
	"mysqldump":   {value: "hPpSu", secret: "p"},
	"mariadb":     {value: "DehPpSu", secret: "ep"},
	"sshpass":     {value: "dfPp", secret: "p"},
	"redis-cli":   {value: "ahnpru", secret: "au"},
	"ldapsearch":  {value: "bDHhpwy", secret: "w"},
	"ldapmodify":  {value: "DfHhpwy", secret: "w"},
	"zip":         {value: "P", secret: "P"},
	"unzip":       {value: "dP", secret: "P"},
	"7z":          {value: "op", secret: "p"},
	"smbclient":   {value: "cDIpU", secret: "U"},
	"git":         {value: "cC", secret: "c"},
	"ssh-keygen":  {value: "bCfNPt", secret: "NP"},
	"helm":        {value: "fn", secret: ""},
	"az":          {value: "gnopu", secret: "p"},
	"wscat":       {value: "Hc", secret: "H"},
	"grpcurl":     {value: "Hd", secret: "Hd"},
	"openssl":     {value: "", secret: ""},
	"skopeo":      {value: "", secret: ""},
	"docker-init": {value: "", secret: ""},
}

// bodyPrograms take request bodies and headers as bare arguments.
var bodyPrograms = []string{"http", "https", "xh", "xhs"}

// Interpreters run code given in an argument. That code can contain anything,
// so it is removed.
var (
	shells       = regexp.MustCompile(`^(sh|bash|dash|zsh|ksh|ash|su|busybox|python[0-9.]*)$`)
	interpreters = regexp.MustCompile(`^(node|nodejs|bun|deno|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|pwsh)$`)
)

// runsCode reports whether the argument after flag bare is code.
func runsCode(prog, bare string) bool {
	switch {
	case shells.MatchString(prog):
		return bare == "--command" || (!strings.HasPrefix(bare, "--") && strings.HasSuffix(bare, "c"))
	case interpreters.MatchString(prog):
		return slices.Contains([]string{"--eval", "--print", "-Command", "-c"}, bare) ||
			(!strings.HasPrefix(bare, "--") && len(bare) <= 5 && strings.ContainsAny(bare, "eEpr"))
	}
	return false
}

// Args returns a process's arguments with secrets removed. The program is the
// path of the running binary.
func Args(program, args string) string {
	if len(args) > maxInput {
		args = args[:maxInput]
	}
	args = strings.ToValidUTF8(args, "?")
	args = scrub(args)

	tokens := tokenize(args)
	prog := path.Base(program)
	login := slices.Contains(tokens, "login")
	hide := false
	for i, t := range tokens {
		if hide {
			tokens[i], hide = mask, false
			continue
		}
		bare := strings.Trim(t, `"`)
		if base := path.Base(bare); base != "." && !strings.HasPrefix(bare, "-") {
			// Follow wrappers such as sudo and env to the command they run.
			if _, known := programs[base]; known || shells.MatchString(base) || interpreters.MatchString(base) || slices.Contains(bodyPrograms, base) {
				prog = base
				continue
			}
		}
		if !login && strings.HasPrefix(bare, "-p") && (prog == "docker" || prog == "podman") {
			continue // publishes a port; only login takes a password here
		}
		tokens[i], hide = flag(prog, t, bare)
	}
	for i, t := range tokens {
		tokens[i] = random(t)
	}
	return truncate(clean(strings.Join(tokens, " ")))
}

// Text removes secrets from text that isn't a command line, such as a name.
func Text(s string) string {
	if len(s) > maxInput {
		s = s[:maxInput]
	}
	return truncate(clean(random(scrub(strings.ToValidUTF8(s, "?")))))
}

// processors are parts of file names that would look random otherwise.
var processors = regexp.MustCompile(`x86_64|i[3-6]86|aarch64|amd64|arm64`)

// Path removes secrets from the path of a file. It looks at each part alone,
// so that a folder's name doesn't hide the name of the file in it.
func Path(s string) string {
	if len(s) > maxInput {
		s = s[:maxInput]
	}
	parts := strings.Split(strings.ToValidUTF8(s, "?"), "/")
	for i, p := range parts {
		parts[i] = scrub(p)
		if bare := processors.ReplaceAllString(parts[i], ""); random(bare) != bare {
			parts[i] = random(bare)
		}
	}
	return truncate(clean(strings.Join(parts, "/")))
}

// scrub removes secrets that can be recognized anywhere in the text.
func scrub(s string) string {
	s = pemBlock.ReplaceAllString(s, mask)
	s = urlLike.ReplaceAllStringFunc(s, cleanURL)
	s = queryLike.ReplaceAllString(s, "?"+mask)
	s = queryRest.ReplaceAllString(s, "&"+mask)
	s = headerLike.ReplaceAllString(s, "$1: "+mask)
	s = authScheme.ReplaceAllString(s, "$1 "+mask)
	s = sensitivePair.ReplaceAllString(s, "${1}"+mask)
	s = envPair.ReplaceAllString(s, "${1}${2}"+mask)
	return knownToken.ReplaceAllString(s, mask)
}

func cleanURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		scheme, _, _ := strings.Cut(s, "://")
		return scheme + "://" + mask
	}
	user := ""
	if u.User != nil {
		user = mask + "@"
	}
	rest := u.EscapedPath()
	if u.RawQuery != "" || u.ForceQuery {
		rest += "?" + mask
	}
	if u.Fragment != "" {
		rest += "#" + mask
	}
	return u.Scheme + "://" + user + u.Host + rest
}

// flag redacts one argument. It reports whether the next one must be hidden.
func flag(prog, t, bare string) (string, bool) {
	if !strings.HasPrefix(bare, "-") || bare == "-" || bare == "--" {
		if slices.Contains(bodyPrograms, prog) {
			if i := strings.IndexAny(bare, "=:@"); i > 0 && !strings.Contains(bare, "://") {
				return bare[:i+1] + mask, false
			}
		}
		if strings.ContainsRune(t, '\n') {
			return mask, false
		}
		return t, false
	}
	name, value, hasValue := strings.Cut(bare, "=")
	short := !strings.HasPrefix(bare, "--")

	if !hasValue && runsCode(prog, bare) {
		return bare, true
	}
	if f, ok := programs[prog]; ok && short {
		for i, r := range bare[1:] {
			if !strings.ContainsRune(f.value, r) {
				continue
			}
			if !strings.ContainsRune(f.secret, r) {
				return t, false
			}
			end := 1 + i + utf8.RuneLen(r)
			if end == len(bare) {
				return bare, true
			}
			return bare[:end] + mask, false
		}
	}
	// A single dash with one or two letters says too little to judge by name.
	if short && len(name) <= 3 {
		return t, false
	}
	if sensitiveFlag.MatchString(name) {
		if hasValue {
			if value == "" {
				return name + "=", false
			}
			return name + "=" + mask, false
		}
		return bare, true
	}
	return t, false
}

// tokenize splits on spaces, keeping a quoted argument whole.
func tokenize(s string) []string {
	var tokens []string
	for s = strings.TrimLeft(s, " "); s != ""; s = strings.TrimLeft(s, " ") {
		end := -1
		if s[0] == '"' {
			for i := 1; i < len(s); i++ {
				if s[i] == '"' && (i+1 == len(s) || s[i+1] == ' ') {
					end = i + 1
					break
				}
			}
			if end < 0 {
				end = len(s)
			}
		} else if end = strings.IndexByte(s, ' '); end < 0 {
			end = len(s)
		}
		tokens = append(tokens, s[:end])
		s = s[end:]
	}
	return tokens
}

// random hides strings that look randomly generated, such as API keys.
func random(s string) string {
	return word.ReplaceAllStringFunc(s, func(w string) string {
		// Keep a name in front of the value, as in key=value.
		if i := strings.IndexByte(w, '='); i > 0 && i < len(w)-1 && !strings.HasPrefix(w[i:], "==") {
			return w[:i+1] + random(w[i+1:])
		}
		if looksRandom(w) {
			return mask
		}
		return w
	})
}

func looksRandom(w string) bool {
	var digits, letters, upper, lower, changes int
	var prev rune
	for _, r := range w {
		c := 'x'
		switch {
		case unicode.IsDigit(r):
			digits++
			c = 'd'
		case unicode.IsUpper(r):
			upper++
			c = 'u'
		case unicode.IsLower(r):
			lower++
			c = 'l'
		}
		if prev != 0 && c != prev {
			changes++
		}
		prev = c
	}
	letters = upper + lower
	n := float64(len(w))
	switch {
	case letters == 0:
		return digits >= 20
	case digits > 0 && hexadecimal.MatchString(w):
		return true
	case digits >= 3 && entropy(w) >= 3.0 && float64(changes)/n >= 0.2:
		return true
	case len(w) >= 24 && digits >= 3 && entropy(w) >= 3.0:
		return true
	case len(w) < 20 || upper == 0 || lower == 0:
		return false
	case float64(changes)/n >= 0.42:
		return true
	}
	// Names in mixed case have few capitals, and random strings nearly as many
	// as small letters.
	return float64(min(upper, lower))/float64(letters) >= 0.2 && float64(changes)/n >= 0.25
}

// entropy is the Shannon entropy of s in bits per character.
func entropy(s string) float64 {
	counts := make(map[rune]float64)
	for _, r := range s {
		counts[r]++
	}
	var e float64
	n := float64(utf8.RuneCountInString(s))
	for _, c := range counts {
		e -= c / n * math.Log2(c/n)
	}
	return e
}

// clean replaces control and other invisible characters, which could hide text
// or fake a line in a log.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}

func truncate(s string) string {
	r := []rune(s)
	if len(r) <= MaxLength {
		return s
	}
	return string(r[:MaxLength-1]) + "…"
}

// Hostname removes tokens with a known format from a hostname. Unlike Text it
// keeps other long labels, which are common in the names of cloud services.
func Hostname(s string) string {
	return foldedToken.ReplaceAllString(s, mask)
}

// foldedToken is knownToken for text in lower case, as DNS names are. It leaves
// out prefixes that begin ordinary words.
var foldedToken = regexp.MustCompile(`(?i)\b(?:gh[a-z]_|github_pat_|glpat-|npm_|pypi-|xox[a-z]-|AKIA|ASIA|AIza|dop_v1_|shp[a-z]{2}_)[a-z0-9_-]{12,}`)
