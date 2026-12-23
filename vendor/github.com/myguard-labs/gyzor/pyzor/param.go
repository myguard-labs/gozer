package pyzor

import (
	"slices"
	"strconv"
	"strings"
)

// The parameters of a Content-Type header, read as email.message and email.utils
// do. Only two matter here, and a header can be as large as the mail, so the
// others are passed over.

// paramValue is the value of a parameter. An extended one (RFC 2231) names its
// character set; charset is nil when that part was malformed.
type paramValue struct {
	text     string
	extended bool
	charset  *string
}

// eachParam calls f with every parameter. The part before the first semicolon,
// normally the type, counts as one too.
func eachParam(header string, f func(name, value string)) {
	for {
		end, quotes := 0, 0
		for { // a semicolon between quotes does not end the parameter
			i := strings.IndexByte(header[end:], ';')
			if i < 0 {
				end = len(header)
				break
			}
			segment := header[end : end+i]
			quotes += strings.Count(segment, `"`) - strings.Count(segment, `\"`)
			end += i
			if quotes%2 == 0 {
				break
			}
			end++
		}
		name, value, found := strings.Cut(header[:end], "=")
		if found {
			name = asciiLower(name)
		}
		f(trimSpace(name), trimSpace(value))
		if end == len(header) {
			return
		}
		header = header[end+1:]
	}
}

// continuation is one piece of a parameter that is spread over several.
type continuation struct {
	number   string // without leading zeros; "" is zero
	missing  bool   // no number at all
	extended bool
	text     string
}

// getParam returns the first parameter with the given name.
func getParam(header, want string) (paramValue, bool) {
	type pieces struct {
		name string
		list []continuation
	}
	var plain *string
	var groups []*pieces
	first, done := true, false
	var result paramValue
	eachParam(header, func(name, value string) {
		wasFirst := first
		first = false
		if done {
			return
		}
		if wasFirst {
			if strings.EqualFold(name, want) {
				result, done = paramValue{text: unquote(value)}, true
			}
			return
		}
		if len(name) < len(want) || !strings.EqualFold(name[:len(want)], want) {
			return
		}
		value = unquote(value)
		if len(name) == len(want) {
			if plain == nil {
				v := unquote(`"` + quote(value) + `"`)
				plain = &v
			}
			return
		}
		number, missing, extended, ok := continuationSuffix(name[len(want):])
		if !ok {
			return
		}
		name = name[:len(want)]
		i := slices.IndexFunc(groups, func(p *pieces) bool { return p.name == name })
		if i < 0 {
			i = len(groups)
			groups = append(groups, &pieces{name: name})
		}
		if extended {
			value = percentDecode(value)
		}
		groups[i].list = append(groups[i].list, continuation{number, missing, extended, value})
	})
	switch {
	case done:
		return result, true
	case plain != nil:
		return paramValue{text: *plain}, true
	case len(groups) == 0:
		return paramValue{}, false
	}
	g := groups[0]
	// Without a number a piece is number 0, unless there is one.
	if slices.ContainsFunc(g.list, func(c continuation) bool { return !c.missing && c.number == "" }) {
		g.list = slices.DeleteFunc(g.list, func(c continuation) bool { return c.missing })
	}
	slices.SortStableFunc(g.list, func(a, b continuation) int {
		if d := len(a.number) - len(b.number); d != 0 {
			return d
		}
		return strings.Compare(a.number, b.number)
	})
	var sb strings.Builder
	extended := false
	for _, c := range g.list {
		extended = extended || c.extended
		sb.WriteString(c.text)
	}
	value := quote(sb.String())
	if !extended {
		return paramValue{text: unquote(`"` + value + `"`)}, true
	}
	out := paramValue{extended: true}
	if parts := strings.SplitN(value, "'", 3); len(parts) == 3 {
		out.charset, value = &parts[0], parts[2]
	}
	out.text = unquote(`"` + value + `"`)
	return out, true
}

// continuationSuffix parses what follows the name: "*", "*1" or "*1*".
func continuationSuffix(s string) (number string, missing, extended, ok bool) {
	if s[0] != '*' {
		return "", false, false, false
	}
	extended = strings.HasSuffix(s, "*")
	digits := s[1:]
	if digits == "" {
		return "", true, extended, true
	}
	digits = strings.TrimSuffix(digits, "*")
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return "", false, false, false
	}
	return strings.TrimLeft(digits, "0"), false, extended, true
}

func quote(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`)
}

func unquote(s string) string {
	if len(s) > 1 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			return strings.ReplaceAll(strings.ReplaceAll(s[1:len(s)-1], `\\`, `\`), `\"`, `"`)
		}
		if s[0] == '<' && s[len(s)-1] == '>' {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// percentDecode replaces %XX by the character with that number.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, lo := unhex(s[i+1]), unhex(s[i+2]); hi >= 0 && lo >= 0 {
				sb.WriteRune(rune(hi<<4 | lo)) // #nosec G115 -- below 256
				i += 2
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// rawUnicodeEscape is str.encode("raw-unicode-escape").
func rawUnicodeEscape(s string) []byte {
	var out []byte
	for _, r := range s {
		switch {
		case r < 0x100:
			out = append(out, byte(r)) // #nosec G115 -- below 256
		case r < 0x10000:
			out = append(out, `\u`+hexPad(r, 4)...)
		default:
			out = append(out, `\U`+hexPad(r, 8)...)
		}
	}
	return out
}

func hexPad(r rune, n int) string {
	s := strconv.FormatInt(int64(r), 16)
	return strings.Repeat("0", n-len(s)) + s
}

// charsetOf returns the character set a Content-Type names, or "".
func charsetOf(contentType string) string {
	v, _ := getParam(contentType, "charset")
	name := v.text
	if v.extended {
		in := "us-ascii"
		if v.charset != nil && *v.charset != "" {
			in = *v.charset
		}
		if c := lookupCodec(in); c != nil {
			if s, bad := c.decode(rawUnicodeEscape(name), dropErrors); !bad {
				name = s
			}
		}
	}
	if !isASCII(name) {
		return ""
	}
	return strings.ReplaceAll(name, "\x00", "") // Pyzor drops these
}

// boundaryOf returns the boundary of a multipart; it can be empty.
func boundaryOf(contentType string) (string, bool) {
	v, ok := getParam(contentType, "boundary")
	if !ok {
		return "", false
	}
	name := v.text
	if v.extended {
		in := "us-ascii"
		if v.charset != nil {
			in = *v.charset
		}
		if c := lookupCodec(in); c != nil {
			name, _ = c.decode(rawUnicodeEscape(name), replaceErrors)
		} else {
			name = unquote(name)
		}
	} else {
		name = unquote(name)
	}
	return strings.TrimRightFunc(name, isPySpace), true
}
