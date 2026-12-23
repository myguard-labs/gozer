package pyzor

import (
	"bytes"
	"strings"
)

// Pyzor leaves the reading of a mail to Python's email package. What that package
// makes of a malformed mail decides which text is digested, so this file follows
// email/feedparser.py (CPython 3.14.11) rather than the RFCs. Every rule that looks
// odd here is one of Python's.

// maxNesting bounds the depth of parts in parts. Python gives up on such a mail
// with an error; here anything deeper is a part without structure.
const maxNesting = 100

// part is a message or a body part. It has either children or a payload.
type part struct {
	ctype       string // "type/subtype", lower case
	contentType string // the whole Content-Type value
	encoding    string // Content-Transfer-Encoding, lower case
	children    []*part
	payload     []byte
}

func (p *part) mainType() string { m, _, _ := strings.Cut(p.ctype, "/"); return m }

// span is a line of the mail with its line end. The empty span is the end of the
// input, or of the part being read.
type span struct{ start, end int }

// matcher recognises the line that ends a part.
type matcher struct {
	separator string // "--" and the boundary; empty: a blank line ends the part
	never     bool
}

func (m matcher) match(line []byte) (found, last bool) {
	if len(line) == 0 || m.never {
		return false, false
	}
	if m.separator == "" {
		return line[0] == '\r' || line[0] == '\n', false
	}
	if len(line) < len(m.separator) || string(line[:len(m.separator)]) != m.separator {
		return false, false
	}
	rest := line[len(m.separator):]
	if len(rest) >= 2 && rest[0] == '-' && rest[1] == '-' {
		rest, last = rest[2:], true
	}
	for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
		rest = rest[1:]
	}
	return len(rest) == 0 || rest[0] == '\r' || rest[0] == '\n', last
}

// mailParser reads lines, which can be put back. A line that ends one of the parts
// around the current one reads as the end of the input.
type mailParser struct {
	raw      []byte
	pos      int
	putBack  []span
	matchers []matcher
	newest   *part // the last part started, or the last multipart finished
}

// parseMail returns the tree of parts of a mail.
func parseMail(raw []byte) *part {
	p := &mailParser{raw: raw}
	return p.message(nil, 0)
}

func (p *mailParser) text(l span) []byte { return p.raw[l.start:l.end] }

func (p *mailParser) unread(l span) { p.putBack = append(p.putBack, l) }

func (p *mailParser) read() span {
	var l span
	if n := len(p.putBack); n > 0 {
		l = p.putBack[n-1]
		p.putBack = p.putBack[:n-1]
	} else {
		l = span{p.pos, p.pos + lineLength(p.raw[p.pos:])}
		p.pos = l.end
	}
	for i := len(p.matchers) - 1; i >= 0; i-- {
		if found, _ := p.matchers[i].match(p.text(l)); found {
			p.unread(l)
			return span{}
		}
	}
	return l
}

// lineLength is the length of the first line of b with its line end.
func lineLength(b []byte) int {
	for i, c := range b {
		switch c {
		case '\n':
			return i + 1
		case '\r':
			if i+1 < len(b) && b[i+1] == '\n' {
				return i + 2
			}
			return i + 1
		}
	}
	return len(b)
}

// lines joins lines. As long as they follow each other in the mail nothing is
// copied; a "From " line put back from behind the headers does not.
type lines struct {
	whole span
	out   []byte
}

func (j *lines) add(p *mailParser, l span) {
	switch {
	case j.out != nil:
		j.out = append(j.out, p.text(l)...)
	case j.whole.start == j.whole.end:
		j.whole = l
	case j.whole.end == l.start:
		j.whole.end = l.end
	default:
		j.out = append(append([]byte{}, p.text(j.whole)...), p.text(l)...)
	}
}

func (j *lines) bytes(p *mailParser) []byte {
	if j.out != nil {
		return j.out
	}
	return p.text(j.whole)
}

// rest reads up to the end of the part.
func (p *mailParser) rest() []byte {
	var body lines
	for l := p.read(); l.start != l.end; l = p.read() {
		body.add(p, l)
	}
	return body.bytes(p)
}

// message reads a message or part: its headers and whatever they announce.
func (p *mailParser) message(parent *part, depth int) *part {
	m := &part{}
	fallback := "text/plain"
	if parent != nil {
		parent.children = append(parent.children, m)
		if parent.ctype == "multipart/digest" {
			fallback = "message/rfc822"
		}
	}
	p.newest = m
	p.headers(m, fallback)

	switch main := m.mainType(); {
	case depth >= maxNesting:
		m.payload = p.rest()
	case m.ctype == "message/delivery-status":
		p.blocks(m, depth)
	case main == "message":
		p.message(m, depth+1)
	case main == "multipart":
		p.multipart(m, depth)
	default:
		m.payload = p.rest()
	}
	return m
}

// blocks reads a delivery status: blocks of headers with a blank line between them.
func (p *mailParser) blocks(m *part, depth int) {
	for {
		p.matchers = append(p.matchers, matcher{})
		p.message(m, depth+1)
		p.matchers = p.matchers[:len(p.matchers)-1]
		p.read() // the blank line, or the end
		l := p.read()
		if l.start == l.end {
			return
		}
		p.unread(l)
	}
}

func (p *mailParser) multipart(m *part, depth int) {
	boundary, ok := boundaryOf(m.contentType)
	if !ok {
		m.payload = p.rest()
		return
	}
	// The bytes of a line above 127 equal no character of a boundary.
	sep := matcher{separator: "--" + boundary, never: !isASCII(boundary)}
	var before lines
	for {
		l := p.read()
		if l.start == l.end {
			break
		}
		found, last := sep.match(p.text(l))
		if last && found {
			break
		}
		if !found {
			before.add(p, l)
			continue
		}
		// Boundary lines directly after each other have no part between them.
		for found {
			l = p.read()
			found, _ = sep.match(p.text(l))
		}
		p.unread(l)

		p.matchers = append(p.matchers, sep)
		p.message(m, depth+1)
		p.matchers = p.matchers[:len(p.matchers)-1]
		// The line end before a boundary belongs to the boundary.
		if n := p.newest; len(n.children) == 0 && n.mainType() != "multipart" {
			n.payload = trimLineEnd(n.payload)
		}
		p.newest = m
	}
	if len(m.children) == 0 {
		m.payload = before.bytes(p) // the boundary never came
	}
	for l := p.read(); l.start != l.end; l = p.read() { // text after the end
	}
}

func trimLineEnd(b []byte) []byte {
	n := len(b)
	switch {
	case n >= 2 && b[n-2] == '\r' && b[n-1] == '\n':
		return b[:n-2]
	case n >= 1 && (b[n-1] == '\n' || b[n-1] == '\r'):
		return b[:n-1]
	}
	return b
}

const fromLine = "From " // starts the envelope line of an mbox

// isHeaderLine: "From ", a continuation, or characters up to a colon. The name may
// be empty.
func isHeaderLine(line []byte) bool {
	if line[0] == ' ' || line[0] == '\t' || isFromLine(line) {
		return true
	}
	for _, c := range line {
		if c == ':' {
			return true
		}
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return false
}

func isFromLine(line []byte) bool { return len(line) >= 5 && string(line[:5]) == fromLine }

// headers reads the headers and fills in the fields of m.
func (p *mailParser) headers(m *part, fallback string) {
	var found []span
	for {
		l := p.read()
		if l.start == l.end {
			break
		}
		text := p.text(l)
		if !isHeaderLine(text) {
			if text[0] != '\r' && text[0] != '\n' {
				p.unread(l) // no blank line: the body starts here
			}
			break
		}
		found = append(found, l)
	}

	var haveType, haveEncoding bool
	var name string
	var value span
	flush := func() {
		switch {
		case strings.EqualFold(name, "content-type") && !haveType:
			haveType, m.contentType = true, headerValue(p.text(value))
		case strings.EqualFold(name, "content-transfer-encoding") && !haveEncoding:
			haveEncoding = true
			m.encoding = asciiLower(trimSpace(headerValue(p.text(value))))
		}
		name = ""
	}
	for i, l := range found {
		text := p.text(l)
		if text[0] == ' ' || text[0] == '\t' {
			value.end = l.end // of no use when there is no name
			continue
		}
		flush()
		if isFromLine(text) {
			if i > 0 && i == len(found)-1 {
				p.unread(l) // the last one is taken for text
				break
			}
			continue
		}
		colon := bytes.IndexByte(text, ':')
		name, value = string(text[:colon]), span{l.start + colon + 1, l.end}
	}
	flush()

	m.ctype = fallback
	if haveType {
		first, _, _ := strings.Cut(m.contentType, ";")
		m.ctype = asciiLower(trimSpace(first))
		if strings.Count(m.ctype, "/") != 1 {
			m.ctype = "text/plain"
		}
	}
}

// headerValue drops the white space around a value. Bytes above 127 have no meaning
// in a header; Python shows each as U+FFFD.
func headerValue(b []byte) string {
	s := strings.TrimRight(strings.TrimLeft(string(b), " \t\r\n"), "\r\n")
	if isASCII(s) {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] < 0x80 {
			sb.WriteByte(s[i])
		} else {
			sb.WriteRune('\uFFFD')
		}
	}
	return sb.String()
}

func isASCII[T string | []byte](s T) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// trimSpace is str.strip().
func trimSpace(s string) string { return strings.TrimFunc(s, isPySpace) }
