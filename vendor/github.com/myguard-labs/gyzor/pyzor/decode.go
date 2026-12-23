package pyzor

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
)

// decodeBody undoes a Content-Transfer-Encoding as Message.get_payload does. What
// cannot be decoded is returned as it is.
func decodeBody(body []byte, encoding string) []byte {
	switch encoding {
	case "quoted-printable":
		return decodeQP(body)
	case "base64":
		return decodeBase64(body)
	case "x-uuencode", "uuencode", "uue", "x-uue":
		if out, err := decodeUU(body); err == nil {
			return out
		}
	}
	return body
}

// decodeQP is binascii.a2b_qp.
func decodeQP(b []byte) []byte {
	if bytes.IndexByte(b, '=') < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		if b[i] != '=' {
			out = append(out, b[i])
			i++
			continue
		}
		i++
		switch {
		case i == len(b): // a lone "=" at the end vanishes
		case b[i] == '\n' || b[i] == '\r': // drops all up to the next line feed
			n := bytes.IndexByte(b[i:], '\n')
			if n < 0 {
				return out
			}
			i += n + 1
		case b[i] == '=':
			out = append(out, '=')
			i++
		case i+1 < len(b) && unhex(b[i]) >= 0 && unhex(b[i+1]) >= 0:
			out = append(out, byte(unhex(b[i])<<4|unhex(b[i+1]))) // #nosec G115 -- two hex digits
			i += 2
		default:
			out = append(out, '=')
		}
	}
	return out
}

// decodeBase64 is decode_b of email/_encoded_words.py.
func decodeBase64(body []byte) []byte {
	joined := make([]byte, 0, len(body))
	for _, c := range body {
		if c != '\r' && c != '\n' {
			joined = append(joined, c)
		}
	}
	// Without foreign characters missing padding is no problem.
	data := bytes.TrimRight(joined, "=")
	pads := len(joined) - len(data)
	if !bytes.ContainsFunc(data, func(r rune) bool { return r >= 0x80 || !isBase64Byte(byte(r)) }) { // #nosec G115 -- below 128
		if n := len(data) % 4; n != 1 && (pads == 0 || (pads <= 2 && (len(joined)%4 == 0 || n == 2 && pads == 1))) {
			out := make([]byte, base64.RawStdEncoding.DecodedLen(len(data)))
			if m, err := base64.RawStdEncoding.Decode(out, data); err == nil {
				return out[:m]
			}
		}
	}
	if out, ok := laxBase64(joined); ok {
		return out
	}
	if out, ok := laxBase64(append(slices.Clip(joined), "=="...)); ok {
		return out
	}
	return joined
}

func isBase64Byte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'
}

// laxBase64 is binascii.a2b_base64: foreign characters are passed over, and so is
// padding with more data behind it. (Python 3.12 and older stop at the padding.)
func laxBase64(b []byte) ([]byte, bool) {
	out := make([]byte, 0, len(b)/4*3+3)
	var quad uint32
	n, pads := 0, 0
	for _, c := range b {
		var v byte
		switch {
		case c == '=':
			if n >= 2 {
				pads++
			}
			continue
		case c >= 'A' && c <= 'Z':
			v = c - 'A'
		case c >= 'a' && c <= 'z':
			v = c - 'a' + 26
		case c >= '0' && c <= '9':
			v = c - '0' + 52
		case c == '+':
			v = 62
		case c == '/':
			v = 63
		default:
			continue
		}
		pads = 0
		quad = quad<<6 | uint32(v)
		if n++; n > 1 {
			out = append(out, byte(quad>>(2*(4-n)))) // #nosec G115 -- the low byte is meant
		}
		n %= 4
	}
	return out, n == 0 || n+pads >= 4
}

var errUU = errors.New("not uuencoded")

// decodeUU is _decode_uu of email/message.py.
func decodeUU(body []byte) ([]byte, error) {
	next := func() ([]byte, bool) {
		if len(body) == 0 {
			return nil, false
		}
		n := lineLength(body)
		line := trimLineEnd(body[:n])
		body = body[n:]
		return line, true
	}
	for {
		line, ok := next()
		if !ok {
			return nil, errUU
		}
		if rest, found := bytes.CutPrefix(line, []byte("begin ")); found {
			mode, _, _ := bytes.Cut(rest, []byte(" "))
			if isOctal(string(mode)) {
				break
			}
		}
	}
	var out []byte
	for {
		line, ok := next()
		switch {
		case !ok || string(bytes.Trim(line, " \t\r\n\f")) == "end":
			return out, nil
		case len(line) == 0:
			return nil, errUU
		}
		data, good := uuLine(line)
		if !good {
			return nil, errUU
		}
		out = append(out, data...)
	}
}

// isOctal reports whether Python's int(s, 8) accepts s.
func isOctal(s string) bool {
	s = trimSpace(s)
	if s != "" && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	if len(s) > 2 && s[0] == '0' && (s[1] == 'o' || s[1] == 'O') {
		s = s[2:]
		if s[0] == '_' {
			s = s[1:]
		}
	}
	digit := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] >= '0' && s[i] <= '7':
			digit = true
		case s[i] == '_' && digit:
			digit = false
		default:
			return false
		}
	}
	return digit
}

// uuLine is binascii.a2b_uu, but passes over what follows the data: get_payload does
// too, because some encoders add characters.
func uuLine(line []byte) ([]byte, bool) {
	want := int((line[0] - ' ') & 63)
	line = line[1:]
	out := make([]byte, 0, want)
	var acc uint32
	bits := 0
	for len(out) < want {
		var v byte // missing characters are spaces that got lost
		if len(line) > 0 {
			if v = line[0]; v < ' ' || v > ' '+64 {
				return nil, false
			}
			v = (v - ' ') & 63
			line = line[1:]
		}
		acc = acc<<6 | uint32(v)
		if bits += 6; bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits)) // #nosec G115 -- the low byte is meant
		}
	}
	return out, true
}
