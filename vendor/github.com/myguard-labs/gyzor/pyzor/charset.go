package pyzor

import (
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// Text is decoded with Python's codecs: the same names, the same tables and the
// same idea of where a wrong sequence ends. The tables are written by
// gen_charsets.py.
//
// Not known here, so read as ASCII: utf-7, unicode_escape, raw_unicode_escape,
// punycode and idna. The JIS X 0213 family and iso-2022-jp-1 and later are read as
// the older character sets they extend.

//go:embed charsets/*.json.gz
var charsetFiles embed.FS

// onError is what happens to bytes that mean nothing.
type onError bool

const (
	dropErrors    onError = false
	replaceErrors onError = true // each becomes U+FFFD
)

// output collects decoded text.
type output struct {
	text    strings.Builder
	onError onError
	failed  bool
}

func (o *output) char(r rune)  { _, _ = o.text.WriteRune(r) }
func (o *output) add(s string) { _, _ = o.text.WriteString(s) }
func (o *output) ascii(c byte) { _ = o.text.WriteByte(c) }

func (o *output) bad() {
	o.failed = true
	if o.onError == replaceErrors {
		o.char(utf8.RuneError)
	}
}

// codec decodes one character set.
type codec struct {
	name string
	run  func(b []byte, o *output)
}

// decode returns the text and whether some of it was wrong.
func (c *codec) decode(b []byte, e onError) (string, bool) {
	if (c.name == "ascii" || c.name == "utf-8") && isASCII(b) {
		return string(b), false
	}
	o := &output{onError: e}
	o.text.Grow(len(b))
	c.run(b, o)
	return o.text.String(), o.failed
}

const none = utf8.RuneError // no character here, in the tables

// charsetNames is names.json: which codec a name means, and the 256 characters of
// the single bytes in it.
type charsetNames struct {
	Alias  map[string]string `json:"alias"`
	Single map[string]string `json:"single"`
	// Modules are the names in Alias that have to be written without a dot.
	Modules []string `json:"modules"`
}

func loadTable(name string, v any) {
	raw, err := charsetFiles.ReadFile("charsets/" + name + ".json.gz")
	if err == nil {
		var z *gzip.Reader
		if z, err = gzip.NewReader(bytes.NewReader(raw)); err == nil {
			err = json.NewDecoder(z).Decode(v)
		}
	}
	if err != nil {
		panic("pyzor: embedded table " + name + ": " + err.Error())
	}
}

var names = sync.OnceValue(func() *charsetNames {
	n := &charsetNames{}
	loadTable("names", n)
	return n
})

// multi is a character set with characters of two bytes and sometimes more.
type multi struct {
	single  [256]rune
	double  [256][]rune
	pairs   map[string]string // two bytes, in hex, that make two characters
	triple  [256][]rune       // euc_jp behind 0x8f
	runs    [][3]int          // gb18030 with four bytes: number, character, how many
	letters [3][]int          // euc_kr syllables written as three letters
}

var (
	multiMu sync.Mutex
	multis  = map[string]*multi{}
)

func loadMulti(name string) *multi {
	multiMu.Lock()
	defer multiMu.Unlock()
	if m := multis[name]; m != nil {
		return m
	}
	var data struct {
		Rows    map[string]string `json:"rows"`
		Rows3   map[string]string `json:"rows3"`
		Pairs   map[string]string `json:"pairs"`
		Runs    [][3]int          `json:"runs"`
		Letters [3][]int          `json:"letters"`
	}
	loadTable(name, &data)
	m := &multi{single: singleTable(name), pairs: data.Pairs, runs: data.Runs, letters: data.Letters}
	fill := func(to *[256][]rune, rows map[string]string) {
		for lead, row := range rows {
			to[unhex(lead[0])<<4|unhex(lead[1])] = []rune(row)
		}
	}
	fill(&m.double, data.Rows)
	fill(&m.triple, data.Rows3)
	multis[name] = m
	return m
}

func singleTable(name string) (t [256]rune) {
	i := 0
	for _, r := range names().Single[name] {
		t[i] = r
		i++
	}
	return t
}

func at(row []rune, i byte) rune {
	if row == nil {
		return none
	}
	return row[i]
}

// normalizeName is encodings.normalize_encoding.
func normalizeName(s string) string {
	var sb strings.Builder
	gap := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '.' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			if gap && sb.Len() > 0 {
				sb.WriteByte('_')
			}
			sb.WriteByte(c)
			gap = false
		} else {
			gap = true
		}
	}
	return sb.String()
}

// lookupCodec finds a codec by any of its names, nil if Python has none.
func lookupCodec(name string) *codec {
	norm := normalizeName(name)
	if norm == "" {
		return nil
	}
	real, ok := names().Alias[norm]
	if !ok {
		norm = strings.ReplaceAll(norm, ".", "_")
		if real, ok = names().Alias[norm]; !ok || slices.Contains(names().Modules, norm) {
			return nil
		}
	}
	c := &codec{name: real}
	switch real {
	case "ascii":
		c.run = decodeASCII
	case "utf-8":
		c.run = decodeUTF8
	case "utf-8-sig":
		c.run = func(b []byte, o *output) { decodeUTF8(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), o) }
	case "utf-16", "utf-16-le", "utf-16-be":
		c.run = func(b []byte, o *output) { decodeUTF16(b, o, real[len("utf-16"):]) }
	case "utf-32", "utf-32-le", "utf-32-be":
		c.run = func(b []byte, o *output) { decodeUTF32(b, o, real[len("utf-32"):]) }
	case "hz":
		c.run = decodeHZ
	case "iso2022_jp":
		c.run = func(b []byte, o *output) { decodeISO2022(b, o, false) }
	case "iso2022_kr":
		c.run = func(b []byte, o *output) { decodeISO2022(b, o, true) }
	case "big5", "big5hkscs", "cp932", "cp949", "cp950", "euc_jp", "euc_kr", "gb18030", "gb2312", "gbk", "johab", "shift_jis":
		c.run = func(b []byte, o *output) { loadMulti(real).decode(b, o) }
	default:
		c.run = func(b []byte, o *output) {
			t := singleTable(real)
			for _, x := range b {
				o.put(t[x])
			}
		}
	}
	return c
}

// put writes a character from a table.
func (o *output) put(r rune) {
	if r == none {
		o.bad()
	} else {
		o.char(r)
	}
}

func decodeASCII(b []byte, o *output) {
	for _, c := range b {
		if c < 0x80 {
			o.ascii(c)
		} else {
			o.bad()
		}
	}
}

func decodeUTF8(b []byte, o *output) {
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r != utf8.RuneError || n > 1 {
			_, _ = o.text.Write(b[:n])
			b = b[n:]
			continue
		}
		o.bad()
		b = b[wrongUTF8(b):]
	}
}

// wrongUTF8 is the length of the start of a character at the head of b that does
// not go on: that counts as one error.
func wrongUTF8(b []byte) int {
	lo, hi, more := byte(0x80), byte(0xbf), 0
	switch c := b[0]; {
	case c >= 0xc2 && c <= 0xdf:
		more = 1
	case c >= 0xe0 && c <= 0xef:
		more = 2
		if c == 0xe0 {
			lo = 0xa0
		} else if c == 0xed {
			hi = 0x9f
		}
	case c >= 0xf0 && c <= 0xf4:
		more = 3
		if c == 0xf0 {
			lo = 0x90
		} else if c == 0xf4 {
			hi = 0x8f
		}
	}
	n := 1
	for ; n <= more && n < len(b) && b[n] >= lo && b[n] <= hi; n++ {
		lo, hi = 0x80, 0xbf
	}
	return n
}

// byteOrder picks the order from the suffix of the name or from the mark at the
// start, which only the name without a suffix takes notice of.
func byteOrder(b []byte, suffix string, size int) (binary.ByteOrder, []byte) {
	if suffix == "-be" {
		return binary.BigEndian, b
	}
	if suffix == "" && len(b) >= size {
		le, be := binary.LittleEndian, binary.BigEndian
		if size == 2 && be.Uint16(b) == 0xfeff || size == 4 && be.Uint32(b) == 0xfeff {
			return be, b[size:]
		}
		if size == 2 && le.Uint16(b) == 0xfeff || size == 4 && le.Uint32(b) == 0xfeff {
			return le, b[size:]
		}
	}
	return binary.LittleEndian, b
}

func decodeUTF16(b []byte, o *output, suffix string) {
	order, b := byteOrder(b, suffix, 2)
	for len(b) >= 2 {
		u := rune(order.Uint16(b))
		b = b[2:]
		switch {
		case u < 0xd800 || u > 0xdfff:
			o.char(u)
		case u > 0xdbff:
			o.bad()
		case len(b) < 2: // half a pair at the end, with a loose byte or without
			o.bad()
			return
		default:
			low := rune(order.Uint16(b))
			if low < 0xdc00 || low > 0xdfff {
				o.bad()
				continue
			}
			o.char((u-0xd800)<<10 + low - 0xdc00 + 0x10000)
			b = b[2:]
		}
	}
	if len(b) > 0 {
		o.bad()
	}
}

func decodeUTF32(b []byte, o *output, suffix string) {
	order, b := byteOrder(b, suffix, 4)
	for ; len(b) >= 4; b = b[4:] {
		u := order.Uint32(b)
		if u > utf8.MaxRune || (u >= 0xd800 && u <= 0xdfff) {
			o.bad()
		} else {
			o.char(rune(u)) // #nosec G115 -- at most MaxRune
		}
	}
	if len(b) > 0 {
		o.bad()
	}
}

const (
	kr1 = 0xa4 // euc_kr: a letter of the alphabet follows
	kr2 = 0xd4 // euc_kr: the empty letter
)

// decode reads characters of one byte and more. Of a wrong sequence only the first
// byte is an error, the next one is looked at again.
func (m *multi) decode(b []byte, o *output) {
	for len(b) > 0 {
		c := b[0]
		if r := m.single[c]; r != none {
			o.char(r)
			b = b[1:]
			continue
		}
		size := 2
		switch {
		case len(b) < 2:
		case m.triple[0xa2] != nil && c == 0x8f:
			size = 3
		case m.runs != nil && b[1] >= '0' && b[1] <= '9':
			size = 4
		case m.letters[0] != nil && c == kr1 && b[1] == kr2:
			size = 8
		}
		if len(b) < size {
			o.bad() // cut off
			return
		}
		r := none
		switch size {
		case 2:
			r = at(m.double[c], b[1])
			if r == none && m.pairs != nil {
				if s, ok := m.pairs[hexByte(c)+hexByte(b[1])]; ok {
					o.add(s)
					b = b[2:]
					continue
				}
			}
		case 3:
			r = at(m.triple[b[1]], b[2])
		case 4:
			var ok bool
			if r, ok = m.fourBytes(b); ok && r == none { // U+FFFD has a code of its own
				o.char(r)
				b = b[4:]
				continue
			}
		case 8:
			r = m.syllable(b)
		}
		o.put(r)
		if r == none {
			size = 1
		}
		b = b[size:]
	}
}

func hexByte(c byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[c>>4], digits[c&15]})
}

func (m *multi) fourBytes(b []byte) (rune, bool) {
	if b[0] < 0x81 || b[0] > 0xfe || b[2] < 0x81 || b[2] > 0xfe || b[3] < '0' || b[3] > '9' {
		return none, false
	}
	n := ((int(b[0]-0x81)*10+int(b[1]-'0'))*126+int(b[2]-0x81))*10 + int(b[3]-'0')
	for _, r := range m.runs {
		if n >= r[0] && n < r[0]+r[2] {
			return rune(r[1] + n - r[0]), true // #nosec G115 -- a character
		}
	}
	return none, false
}

func (m *multi) syllable(b []byte) rune {
	r := rune(0xac00)
	for i := range m.letters {
		lead, c := b[2+2*i], b[3+2*i]
		if lead != kr1 || c < 0xa1 || c > 0xfe || m.letters[i][c-0xa1] < 0 {
			return none
		}
		r += rune(m.letters[i][c-0xa1]) // #nosec G115 -- below 11172
	}
	return r
}

// decodeHZ: "~{" and "~}" switch gb2312 on and off.
func decodeHZ(b []byte, o *output) {
	gb := loadMulti("gb2312")
	chinese := false
	for len(b) > 0 {
		c := b[0]
		switch {
		case c == '~' || (chinese && c < 0x80):
			if len(b) < 2 {
				o.bad()
				return
			}
			if c != '~' {
				r := none
				if b[1] < 0x80 {
					r = at(gb.double[c|0x80], b[1]|0x80)
				}
				if o.put(r); r == none {
					b = b[1:]
					continue
				}
				break
			}
			switch {
			case b[1] == '~' && !chinese:
				o.ascii('~')
			case b[1] == '{' && !chinese:
				chinese = true
			case b[1] == '}' && chinese:
				chinese = false
			case b[1] == '\n' && !chinese:
			default:
				o.bad()
				b = b[1:]
				continue
			}
		case c >= 0x80:
			o.bad()
			b = b[1:]
			continue
		default:
			o.ascii(c)
			b = b[1:]
			continue
		}
		b = b[2:]
	}
}

// Sets that an escape sequence can select in iso-2022: the final byte, plus wide
// for those of two bytes.
const (
	esc     = 0x1b
	setWide = 0x80
	setASC  = 'B'
)

// decodeISO2022 follows Python's _codecs_iso2022.c.
func decodeISO2022(b []byte, o *output, korean bool) {
	g := [2]byte{setASC, setASC}
	shifted, through := false, false // through: in an escape sequence of another kind
	for len(b) > 0 {
		c := b[0]
		if through {
			o.char(rune(c)) // unchecked, also above 127
			b = b[1:]
			through = !isEscapeEnd(c)
			continue
		}
		set := g[0]
		if shifted {
			set = g[1]
		}
		switch {
		case c == esc:
			if len(b) < 2 {
				o.bad()
				return
			}
			if strings.IndexByte("()$.&", b[1]) < 0 {
				o.ascii(esc)
				through = true
				b = b[1:]
				continue
			}
			n, wrong := selectSet(b, &g, korean)
			if wrong {
				o.bad()
			}
			b = b[n:]
		case korean && (c == 0x0e || c == 0x0f):
			shifted = c == 0x0e
			b = b[1:]
		case c >= 0x80:
			o.bad()
			b = b[1:]
		case c < ' ' || set == setASC:
			if c == '\n' {
				shifted = false
			}
			o.ascii(c)
			b = b[1:]
		default:
			n := 1
			if set&setWide != 0 {
				n = 2
			}
			if len(b) < n {
				o.bad()
				return
			}
			o.put(isoChar(set, b))
			b = b[n:]
		}
	}
}

func isEscapeEnd(c byte) bool { return c >= '@' && c <= 'Z' }

// selectSet handles an escape sequence. It returns its length and whether it was
// wrong.
func selectSet(b []byte, g *[2]byte, korean bool) (n int, wrong bool) {
	for i := 1; ; i++ {
		if i >= 16 {
			return 1, true
		}
		if i >= len(b) {
			return len(b), true
		}
		if isEscapeEnd(b[i]) {
			n = i + 1
			break
		}
		if !korean && b[i] == '&' && i+1 < len(b) && b[i+1] == '@' {
			i += 2
		}
	}
	var set, to byte
	switch {
	case n == 3 && b[1] == '$':
		set = b[2] | setWide
	case n == 3 && (b[1] == '(' || b[1] == ')'):
		set, to = b[2], b[1]-'('
	case n == 4 && b[1] == '$' && (b[2] == '(' || b[2] == ')'):
		set, to = b[3]|setWide, b[2]-'('
	case n == 6 && !korean && string(b[3:6]) == "\x1b$B":
		set = 'B' | setWide
	default:
		return n, true
	}
	known := "\xc2\xc0J" // JIS X 0208 of 1983 and 1978, JIS X 0201
	if korean {
		known = "\xc3"
	}
	if set != setASC && strings.IndexByte(known, set) < 0 {
		return n, true
	}
	g[to] = set
	return n, false
}

func isoChar(set byte, b []byte) rune {
	if set == 'J' {
		switch b[0] {
		case '\\':
			return '¥'
		case '~':
			return '‾'
		}
		return rune(b[0])
	}
	if b[1] >= 0x80 {
		return none
	}
	name := "euc_jp"
	if set == 'C'|setWide {
		name = "euc_kr"
	}
	return at(loadMulti(name).double[b[0]|0x80], b[1]|0x80)
}
