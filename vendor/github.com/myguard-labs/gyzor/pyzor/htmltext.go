package pyzor

import (
	"html"
	"strings"
	"unicode/utf8"
)

// Pyzor takes the text out of HTML with Python's html.parser, called with all the
// HTML at once but never told that this was the end. This file follows
// html/parser.py of CPython 3.14.11, so what it leaves unread stays out here too.

const htmlSpace = "\t\n\r\f "

func isHTMLSpace(c byte) bool { return strings.IndexByte(htmlSpace, c) >= 0 }

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// htmlText returns the text of s outside script and style elements, the pieces
// separated by spaces.
func htmlText(s string) string {
	h := &htmlReader{s: s, collect: true}
	h.read()
	return h.out.String()
}

type htmlReader struct {
	s       string
	out     strings.Builder
	collect bool    // not in a script or style element
	raw     string  // element in which only its end tag counts
	noQuote [2]bool // no ' or " from here to the end
	noClose bool    // no end of a comment from here to the end
}

// text handles a piece of text.
func (h *htmlReader) text(s string) {
	if !h.collect {
		return
	}
	if s = trimSpace(s); s == "" {
		return
	}
	if h.out.Len() > 0 {
		h.out.WriteByte(' ')
	}
	h.out.WriteString(s)
}

func (h *htmlReader) startTag(name string) {
	if name == "script" || name == "style" {
		h.collect = false
	}
}

func (h *htmlReader) endTag(name string) {
	if name == "script" || name == "style" {
		h.collect = true
	}
}

func (h *htmlReader) read() {
	s := h.s
	for i := 0; i < len(s); {
		if h.raw != "" {
			j := h.rawEnd(i)
			if j < 0 {
				return
			}
			if t := s[i:j]; h.raw == "textarea" || h.raw == "title" {
				h.text(unescapeHTML(t))
			} else {
				h.text(t)
			}
			i = j
		} else {
			j := strings.IndexByte(s[i:], '<')
			if j < 0 {
				if !cutEntity(s[i:]) {
					h.text(unescapeHTML(s[i:]))
				}
				return
			}
			if j > 0 {
				h.text(unescapeHTML(s[i : i+j]))
			}
			i += j
		}
		if i == len(s) {
			return
		}
		next := h.markup(i)
		if next < 0 {
			return // unfinished
		}
		i = next
	}
}

// cutEntity: text at the end that may break off in an entity is left unread. Python
// looks at the last 34 characters for that.
func cutEntity(s string) bool {
	from := len(s)
	for n := 0; n < 34 && from > 0; n++ {
		_, size := utf8.DecodeLastRuneInString(s[:from])
		from -= size
	}
	i := strings.LastIndexByte(s[from:], '&')
	return i >= 0 && !strings.ContainsAny(s[from+i:], htmlSpace+";")
}

// rawEnd finds the end tag of the element that is read as text.
func (h *htmlReader) rawEnd(i int) int {
	if h.raw == "plaintext" {
		return len(h.s)
	}
	for {
		j := strings.Index(h.s[i:], "</")
		if j < 0 {
			return -1
		}
		i += j
		end := i + 2 + len(h.raw)
		if end >= len(h.s) {
			return -1
		}
		if c := h.s[end]; (isHTMLSpace(c) || c == '/' || c == '>') && asciiLower(h.s[i+2:end]) == h.raw {
			return i
		}
		i += 2
	}
}

// markup handles what starts with the "<" at i and returns where it ends, or -1.
func (h *htmlReader) markup(i int) int {
	rest := h.s[i:]
	until := func(from int, end string) int {
		if from > len(rest) {
			return -1
		}
		j := strings.Index(rest[from:], end)
		if j < 0 {
			return -1
		}
		return i + from + j + len(end)
	}
	switch {
	case len(rest) == 1:
		return -1
	case isLetter(rest[1]):
		return h.start(i)
	case strings.HasPrefix(rest, "</"):
		if len(rest) == 2 || !isLetter(rest[2]) {
			return until(2, ">")
		}
		end, name, _ := h.tag(i + 2)
		if end >= 0 {
			h.endTag(name)
			h.raw = ""
		}
		return end
	case strings.HasPrefix(rest, "<!--"):
		return h.comment(i)
	case strings.HasPrefix(rest, "<![CDATA["):
		return until(9, "]]>")
	case rest[1] == '!' || rest[1] == '?':
		return until(2, ">")
	}
	h.text("<")
	return i + 1
}

func (h *htmlReader) comment(i int) int {
	s := h.s
	switch rest := s[i+4:]; { // empty, whatever follows
	case strings.HasPrefix(rest, ">"):
		return i + 5
	case strings.HasPrefix(rest, "->"):
		return i + 6
	}
	for j := i + 4; !h.noClose; j++ {
		n := strings.Index(s[j:], "--")
		if n < 0 {
			h.noClose = true
			break
		}
		j += n
		if strings.HasPrefix(s[j+2:], ">") {
			return j + 3
		}
		if strings.HasPrefix(s[j+2:], "!>") {
			return j + 4
		}
	}
	return -1
}

func (h *htmlReader) start(i int) int {
	end, name, empty := h.tag(i + 1)
	if end < 0 {
		return -1
	}
	h.startTag(name)
	if empty {
		h.endTag(name)
		return end
	}
	switch name {
	case "script", "style", "xmp", "iframe", "noembed", "noframes", "plaintext", "textarea", "title":
		h.raw = name
	}
	return end
}

// tag reads a tag from its name on. empty tells that it ends in "/>" where the "/"
// is not part of a value.
func (h *htmlReader) tag(i int) (end int, name string, empty bool) {
	s := h.s
	j := i
	for j < len(s) && !isHTMLSpace(s[j]) && s[j] != '/' && s[j] != '>' {
		j++
	}
	name = asciiLower(s[i:j])
	for {
		slash := false
		for j < len(s) && (isHTMLSpace(s[j]) || s[j] == '/') {
			slash = s[j] == '/'
			j++
		}
		if j == len(s) {
			return -1, "", false
		}
		if s[j] == '>' {
			return j + 1, name, slash
		}
		if p := s[j-1]; !isHTMLSpace(p) && p != '/' && p != '\'' && p != '"' {
			return -1, "", false
		}
		// The name of an attribute can start with any character, "=" too.
		for j++; j < len(s) && !isHTMLSpace(s[j]) && strings.IndexByte("/>=", s[j]) < 0; j++ {
		}
		j = h.value(j)
	}
}

// value reads "= value" at j, if it is there.
func (h *htmlReader) value(j int) int {
	s := h.s
	k := j
	for k < len(s) && isHTMLSpace(s[k]) {
		k++
	}
	if k == len(s) || s[k] != '=' {
		return j
	}
	k++
	sign := k
	for k < len(s) && isHTMLSpace(s[k]) {
		k++
	}
	if k < len(s) && (s[k] == '\'' || s[k] == '"') {
		q := 0
		if s[k] == '"' {
			q = 1
		}
		if !h.noQuote[q] {
			if n := strings.IndexByte(s[k+1:], s[k]); n >= 0 {
				return k + n + 2
			}
			h.noQuote[q] = true
		}
		// No closing quote. With a space before it the value is empty and the quote
		// starts an attribute; without one this is no value at all.
		if k > sign {
			return k - 1
		}
		return j
	}
	for k < len(s) && !isHTMLSpace(s[k]) && s[k] != '>' {
		k++
	}
	return k
}

// unescapeHTML is html.unescape.
func unescapeHTML(s string) string {
	i := strings.IndexByte(s, '&')
	if i < 0 {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for ; i >= 0; i = strings.IndexByte(s, '&') {
		sb.WriteString(s[:i])
		s = s[i:]
		n := 0
		if len(s) > 1 && s[1] == '#' {
			n = numericEntity(s, &sb)
		} else {
			n = 1
			for n < len(s) && n < 33 && (isLetter(s[n]) || s[n] >= '0' && s[n] <= '9') {
				n++
			}
			if n < len(s) && s[n] == ';' {
				n++
			}
			sb.WriteString(html.UnescapeString(s[:n]))
		}
		if n == 0 {
			sb.WriteByte('&')
			n = 1
		}
		s = s[n:]
	}
	sb.WriteString(s)
	return sb.String()
}

// numericEntity decodes "&#...": the length is 0 if it is none.
func numericEntity(s string, sb *strings.Builder) int {
	i, base := 2, rune(10)
	if i < len(s) && s[i]|0x20 == 'x' {
		i, base = 3, 16
	}
	first := i
	n := rune(0)
	for ; i < len(s); i++ {
		d := rune(unhex(s[i])) // #nosec G115 -- below 16
		if d < 0 || d >= base {
			break
		}
		if n = n*base + d; n > utf8.MaxRune {
			n = utf8.MaxRune + 1
		}
	}
	if i == first {
		return 0
	}
	if i < len(s) && s[i] == ';' {
		i++
	}
	switch {
	case n == 0 || n > utf8.MaxRune || (n >= 0xd800 && n <= 0xdfff):
		sb.WriteRune(utf8.RuneError)
	case n >= 0x80 && n <= 0x9f:
		sb.WriteRune(numericC1[n-0x80])
	case n == '\t' || n == '\n' || n == '\f' || n == '\r':
		sb.WriteRune(n)
	case n < ' ' || n == 0x7f || (n >= 0xfdd0 && n <= 0xfdef) || n&0xfffe == 0xfffe: // nothing
	default:
		sb.WriteRune(n)
	}
	return i
}

// numericC1 are the characters 128 to 159, which mean those of windows-1252.
var numericC1 = []rune("€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ")
