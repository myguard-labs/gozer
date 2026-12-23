// Package pyzor computes the Pyzor message digest.
//
// It is a byte-exact reimplementation of pyzor's pyzor/digest.py
// (DataDigester), so the SHA1 hex value produced here matches what the
// reference pyzor client sends to the server. Any divergence means the server
// sees a different signature and the report/check is useless, so the algorithm
// is reproduced faithfully and guarded by a parity test against real pyzor.
//
// Reference: pyzor 1.1.2, pyzor/digest.py.
package pyzor

import (
	"crypto/sha1" // #nosec G505 -- pyzor wire protocol mandates SHA1; not a security primitive here
	"encoding/hex"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Tunables, identical to pyzor/digest.py.
const (
	minLineLength  = 8 // minimum normalized line length to include
	atomicNumLines = 4 // <= this many lines -> digest the whole message
)

// digestSpec mirrors pyzor's `digest_spec = [(20, 3), (60, 3)]`: at 20% and 60%
// into the line list, take 3 lines each.
var digestSpec = [][2]int{{20, 3}, {60, 3}}

// Normalization patterns, identical to pyzor/digest.py. Order of application
// matters: long strings, then emails, then URLs, then all whitespace, then trim.
//
// pyzor runs these on Python str with the Unicode regex engine, so \s/\S use the
// Unicode whitespace set, NOT just ASCII. wsClass reproduces Python's \s: the
// Unicode White_Space property plus \x1c-\x1f (which Python's \s and str.isspace
// also treat as whitespace). Getting this wrong diverges the digest for any
// message containing NBSP, ideographic space, etc.
const wsClass = `\t\n\x0b\f\r \x{1c}-\x{1f}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

var (
	emailPtrn = regexp.MustCompile(`[^` + wsClass + `]+@[^` + wsClass + `]+`)
	urlPtrn   = regexp.MustCompile(`(?i)[a-z\x{130}\x{131}]+:[^` + wsClass + `]+`)
)

// Compute returns the lowercase SHA1 hex digest of msg, where msg is the raw
// RFC-822 message bytes.
func Compute(msg []byte) string {
	var lines []string
	eachPayload(parseMail(msg), func(payload string) {
		eachLine(payload, func(line string) {
			if len(line) < minLineLength {
				return // most lines of a mail made to exhaust the memory
			}
			if norm := normalize(line); shouldHandleLine(norm) {
				lines = append(lines, norm)
			}
		})
	})

	h := sha1.New() // #nosec G401 -- pyzor protocol mandates SHA1 for the message digest
	if len(lines) <= atomicNumLines {
		for _, ln := range lines {
			_, _ = io.WriteString(h, rstrip(ln))
		}
	} else {
		for _, spec := range digestSpec {
			offset, length := spec[0], spec[1]
			start := offset * len(lines) / 100
			for i := 0; i < length; i++ {
				idx := start + i
				if idx >= 0 && idx < len(lines) {
					_, _ = io.WriteString(h, rstrip(lines[idx]))
				}
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// normalize mirrors DataDigester.normalize: strip NULs, blank out long tokens /
// emails / URLs, remove ALL whitespace, then trim.
func normalize(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	s = removeLongRuns(s)
	if strings.IndexByte(s, '@') >= 0 {
		s = emailPtrn.ReplaceAllString(s, "")
	}
	if strings.IndexByte(s, ':') >= 0 {
		s = urlPtrn.ReplaceAllString(s, "")
	}
	return removePyWhitespace(s)
}

func removeLongRuns(s string) string {
	runStart, runes, last := 0, 0, 0
	var out strings.Builder
	for i, r := range s {
		if !isPySpace(r) {
			if runes == 0 {
				runStart = i
			}
			runes++
			continue
		}
		if runes >= 10 {
			if out.Cap() == 0 {
				out.Grow(len(s))
			}
			out.WriteString(s[last:runStart])
			last = i
		}
		runes = 0
	}
	if runes >= 10 {
		if out.Cap() == 0 {
			out.Grow(len(s))
		}
		out.WriteString(s[last:runStart])
		last = len(s)
	}
	if out.Cap() == 0 {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

// isPySpace matches Python str.strip()'s whitespace set (== wsClass above). After
// wsPtrn removal there is nothing left to strip, but keep it consistent.
func isPySpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0x85, 0xa0, 0x1680,
		0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	if r >= 0x1c && r <= 0x1f {
		return true
	}
	if r >= 0x2000 && r <= 0x200a {
		return true
	}
	return false
}

// shouldHandleLine mirrors pyzor: min_line_length is a CHARACTER (rune) count,
// not a byte count.
func shouldHandleLine(s string) bool {
	return utf8.RuneCountInString(s) >= minLineLength
}

func removePyWhitespace(s string) string {
	first := -1
	for i, r := range s {
		if isPySpace(r) {
			first = i
			break
		}
	}
	if first < 0 {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	out.WriteString(s[:first])
	last := first
	for i, r := range s[first:] {
		if !isPySpace(r) {
			continue
		}
		i += first
		out.WriteString(s[last:i])
		last = i + utf8.RuneLen(r)
	}
	out.WriteString(s[last:])
	return out.String()
}

// rstrip removes trailing ASCII whitespace, matching Python bytes.rstrip().
func rstrip(s string) string {
	return strings.TrimRight(s, " \t\n\r\x0b\x0c")
}

// eachLine calls f with every line of Python's str.splitlines(), for the line boundaries that occur
// in mail: \r\n, \r, \n, \v, \f, \x1c-\x1e, \x85, U+2028, U+2029.
func eachLine(s string, f func(string)) {
	start := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch r {
		case '\n', '\v', '\f', '\x1c', '\x1d', '\x1e', '\u0085', '\u2028', '\u2029':
			f(s[start:i])
			i += size
			start = i
		case '\r':
			f(s[start:i])
			i += size
			if i < len(s) && s[i] == '\n' {
				i++
			}
			start = i
		default:
			i += size
		}
	}
	if start < len(s) {
		f(s[start:])
	}
}

// eachPayload calls f with the text of every part, like DataDigester.digest_payloads:
//   - text/* is decoded, and of text/html only the text is kept;
//   - any other part without children is passed on as it is in the mail, encoded.
func eachPayload(p *part, f func(string)) {
	for _, c := range p.children {
		eachPayload(c, f)
	}
	switch {
	case len(p.children) > 0:
	case p.mainType() == "text":
		c := lookupCodec(charsetOf(p.contentType))
		if c == nil {
			c = lookupCodec("ascii")
		}
		text, _ := c.decode(decodeBody(p.payload, p.encoding), dropErrors)
		if p.ctype == "text/html" {
			text = htmlText(text)
		}
		f(text)
	case isASCII(p.payload):
		f(string(p.payload))
	default:
		c := lookupCodec(charsetOf(p.contentType))
		if c == nil {
			c = lookupCodec("ascii")
		}
		text, _ := c.decode(p.payload, replaceErrors)
		f(text)
	}
}
