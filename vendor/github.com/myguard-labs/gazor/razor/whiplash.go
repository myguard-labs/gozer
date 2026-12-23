package razor

import (
	"crypto/sha1" // #nosec G505 -- razor protocol mandates SHA1; not a security primitive here
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

var (
	reHexEsc   = regexp.MustCompile(`%([0-9A-Fa-f]{2})`)
	reDecEsc   = regexp.MustCompile(`&#([0-9]{2,3});`)
	reHref     = regexp.MustCompile(`(?is)^.*?href\s*=\s*"?https?://?(.*)$`)
	reHTTP     = regexp.MustCompile(`(?is)^.*?https?://?(.*)$`)
	reAHref    = regexp.MustCompile(`^a href`)
	reStripAH  = regexp.MustCompile(`^a href\s*=\s*`)
	reStripHT  = regexp.MustCompile(`(?i)^http://`)
	reTermHref = regexp.MustCompile(`(?s)(.*?)[>"/?<]`)
	reTermBare = regexp.MustCompile("(?s)(.*?)[>\"/?<\n\r]")
	reAuth     = regexp.MustCompile(`(?si)^[^@]*@`)
	reEqPrefix = regexp.MustCompile(`(?si)\S+=`)
	reCutWS    = regexp.MustCompile(`(?s)[\r\n\s].*$`)
	rePort     = regexp.MustCompile(`:.*$`)
	reIP       = regexp.MustCompile(`^[\d.]+$`)
	reAutolink = regexp.MustCompile(`(?i)\s+(www.[^ /><"` + "\r\n" + `]+)`)
)

// Whiplash computes the razor Whiplash (E8) signatures of text (one per extracted
// URL host), byte-exact with Razor2::Signature::Whiplash->whiplash. Returns nil if
// no hosts are found.
//
// Each signature is SHA1(host)[:12] + SHA1(corrected_len)[:4]. NB: the second hash
// is of corrected_len ALONE, not host+len — razor's Digest::SHA1 hexdigest is
// destructive (resets), so the comment in the perl ("host and corrected length") is
// wrong about the bytes. corrected_len = len(text) - len(text)%100.
func Whiplash(text string) []string { return whiplash(text, len(text)) }

// whiplash is Whiplash limited to the first max distinct hosts.
func whiplash(text string, max int) []string {
	if text == "" {
		return nil
	}
	hosts := extractHosts(text, max)
	if len(hosts) == 0 {
		return nil
	}
	corrected := sha1hex(strconv.Itoa(len(text) - (len(text) % 100)))[:4]
	sigs := make([]string, 0, len(hosts))
	for _, host := range hosts {
		sigs = append(sigs, sha1hex(host)[:12]+corrected)
	}
	return sigs
}

// perlChr is perl chr() on a byte string: one byte up to 255, UTF-8 above.
func perlChr(n int64) string {
	if n >= 0 && n <= 0xff {
		return string([]byte{byte(n)})
	}
	return string(rune(n)) // #nosec G115 -- parsed as 32 bits
}

// extractHosts returns the distinct hosts named by the URLs in text, in order of
// appearance, stopping at max. A message can hold tens of thousands of them and
// each one costs a server query.
func extractHosts(text string, max int) []string {
	if strings.IndexByte(text, '%') >= 0 {
		text = reHexEsc.ReplaceAllStringFunc(text, func(m string) string {
			return perlChr(int64(hexval(m[1])<<4 | hexval(m[2])))
		})
	}
	if strings.Contains(text, "&#") {
		text = reDecEsc.ReplaceAllStringFunc(text, func(m string) string {
			n, _ := strconv.ParseInt(reDecEsc.FindStringSubmatch(m)[1], 10, 32)
			return perlChr(n)
		})
	}

	// Autolinks (\s+www.<...>, e.g. Outlook) are collected RAW and kept ahead of
	// the http-extracted hosts — but only if an http/href URL is also present.
	// With no such URL, razor's extract_hosts returns () and the autolinks are
	// discarded along with everything else.
	// Perl keeps repeated autolinks; the repeats only ask the same question again.
	var hosts []string
	seen := map[string]bool{}
	add := func(h string) {
		if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	if containsASCIIFold(text, "www.") {
		for rest := text; len(hosts) < max; {
			m := reAutolink.FindStringSubmatchIndex(rest)
			if m == nil {
				break
			}
			add(rest[m[2]:m[3]])
			rest = rest[m[1]:]
		}
	}

	if containsASCIIFold(text, "href") {
		if m := reHref.FindStringSubmatch(text); m != nil {
			text = "a href = http://" + m[1]
		} else if m := reHTTP.FindStringSubmatch(text); m != nil {
			text = "http://" + m[1]
		} else {
			return nil
		}
	} else if m := reHTTP.FindStringSubmatch(text); m != nil {
		text = "http://" + m[1]
	} else {
		return nil
	}

	for len(hosts) < max {
		host := nextHost(text)
		if host == "" {
			break
		}
		canonical := host
		if !reIP.MatchString(host) {
			canonical = canonify(host)
		}
		if len(canonical) > 1 && strings.Contains(canonical, ".") {
			add(canonical)
		}
		var ok bool
		if text, ok = afterNextHTTP(text); !ok {
			break
		}
	}
	return hosts
}

// afterNextHTTP ports the step to the next URL, perl m"http://(.*)$". Without /s
// the dot stops at a newline, so only a URL on the last line of text matches.
// Razor therefore looks at the first URL of a message and at those on its last
// line, and never at the ones between; asking for more would send signatures no
// other Razor client computes.
func afterNextHTTP(text string) (string, bool) {
	text = strings.TrimSuffix(text, "\n") // $ also matches before a final newline
	text = text[strings.LastIndexByte(text, '\n')+1:]
	_, rest, ok := strings.Cut(text, "http://")
	return rest, ok
}

func containsASCIIFold(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	for i := 0; i+len(substr) <= len(s); i++ {
		match := true
		for j := range len(substr) {
			a, b := s[i+j], substr[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// nextHost ports Razor2::Signature::Whiplash::next_host.
func nextHost(w string) string {
	insideHref := false
	if reAHref.MatchString(w) {
		insideHref = true
		w = replaceFirst(reStripAH, w, "")
	}
	w = replaceFirst(reStripHT, w, "")
	if insideHref {
		if m := reTermHref.FindStringSubmatch(w); m != nil {
			w = m[1]
		}
	} else {
		if m := reTermBare.FindStringSubmatch(w); m != nil {
			w = m[1]
		}
	}
	w = replaceFirst(reAuth, w, "")
	w = replaceFirst(reEqPrefix, w, "")
	host := lowerASCII(replaceFirst(reCutWS, w, ""))
	host = strings.ReplaceAll(host, "=", "")
	host = strings.TrimRight(host, " \t\r\n")
	host = replaceFirst(rePort, host, "")
	return strings.TrimSuffix(host, ".")
}

// canonify reduces a hostname to its registrable domain using the DPL (first match
// wins). Ports Razor2::Signature::Whiplash::canonify with byte-literal suffix
// matching instead of per-pattern compiled regexes (the old approach compiled
// ~1000 regexes per host). A dot pattern like ".com" reproduces the perl
// ([^.]+\Q.com\E)$ — the one non-empty label immediately before the pattern.
func canonify(host string) string {
	for _, pattern := range dpl {
		if !strings.HasSuffix(host, pattern) {
			continue
		}
		if strings.HasPrefix(pattern, ".") {
			label := host[:len(host)-len(pattern)]
			if i := strings.LastIndexByte(label, '.'); i >= 0 {
				label = label[i+1:]
			}
			if label != "" { // perl [^.]+ requires at least one label char
				return label + pattern
			}
			continue
		}
		return pattern
	}
	return host
}

func replaceFirst(re *regexp.Regexp, s, repl string) string {
	loc := re.FindStringIndex(s)
	if loc == nil {
		return s
	}
	return s[:loc[0]] + repl + s[loc[1]:]
}

// lowerASCII is perl lc() on a byte string: only A-Z change. strings.ToLower
// would replace every invalid UTF-8 byte with U+FFFD, giving different hosts the
// same signature.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func sha1hex(s string) string {
	h := sha1.New() // #nosec G401 -- razor protocol mandates SHA1
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}
