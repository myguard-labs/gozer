// Contains code ported or generated from DCC 2.3.169. The DCC notice and its
// conditions are in LICENSE.DCC and apply to this file.

package dcc

import "bytes"

// hdrBufLen mirrors the size of dccproc's header line buffer (dccproc.c:main).
const hdrBufLen = 20 * hdrCkMax

// headerReader ports dccproc's get_hdr: it returns the unfolded header fields one
// at a time, shortened exactly as C shortens them, because the checksums depend
// on it.
type headerReader struct {
	msg []byte
	buf [hdrBufLen]byte
}

// gets ports fgets into buf[at:] and returns the length up to the first NUL.
// Whatever follows a NUL on the same line is lost, as in C.
func (h *headerReader) gets(at int) int {
	line := h.msg[:min(len(h.msg), hdrBufLen-at-1)]
	if nl := bytes.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl+1]
	}
	h.msg = h.msg[len(line):]
	if nul := bytes.IndexByte(line, 0); nul >= 0 {
		line = line[:nul]
	}
	n := copy(h.buf[at:], line)
	h.buf[at+n] = 0
	return n
}

// next returns the next header field, valid until the following call. ok is
// false at the blank line that ends the header, and at the end of the message;
// h.msg is then the body.
func (h *headerReader) next() (field []byte, ok bool) {
	n := 0
	for len(h.msg) > 0 {
		n += h.gets(n)
		if n > 2*hdrCkMax {
			last := h.buf[n-1]
			n = hdrCkMax + copy(h.buf[hdrCkMax:], "\r\n")
			if last != '\n' {
				continue // the rest of this line
			}
		}
		// C does not look for a continuation after a line this short.
		if n > 2 && len(h.msg) > 0 && (h.msg[0] == ' ' || h.msg[0] == '\t') {
			continue
		}
		return h.field(), !isBlankLine(h.buf[:n])
	}
	return h.field(), n > 0
}

// field returns the text in the buffer up to its NUL. After a shortening C does
// not end the string at the new length, so the old rest of the line still counts.
func (h *headerReader) field() []byte {
	return h.buf[:bytes.IndexByte(h.buf[:], 0)]
}

// isBlankLine reports whether a line is the header/body separator.
func isBlankLine(line []byte) bool {
	return string(line) == "\n" || string(line) == "\r\n"
}

// parseReturnPath ports ck.c:parse_return_path — the env-from value of a
// Return-Path header (leading blanks skipped, trailing CR/LF stripped).
func parseReturnPath(f []byte) (string, bool) {
	if !hasPrefixFold(f, "Return-Path:") {
		return "", false
	}
	v := f[len("Return-Path:"):]
	for len(v) > 0 && (v[0] == ' ' || v[0] == '\t') {
		v = v[1:]
	}
	for len(v) > 0 && (v[len(v)-1] == '\r' || v[len(v)-1] == '\n') {
		v = v[:len(v)-1]
	}
	if len(v) == 0 {
		return "", false
	}
	return string(v[:min(len(v), hdrCkMax)]), true
}

// parseUnixFrom ports ck.c:parse_unix_from — the address of a UNIX mbox
// "From sender date" line that some mail stores put before the first header.
func parseUnixFrom(f []byte) (string, bool) {
	if len(f) < len("From ") || string(f[:len("From ")]) != "From " {
		return "", false
	}
	v := f[len("From "):]
	for len(v) > 0 && v[0] == ' ' {
		v = v[1:]
	}
	sp := bytes.IndexByte(v, ' ')
	if sp <= 0 {
		return "", false
	}
	return string(v[:min(sp, hdrCkMax)]), true
}

// isHeaderField reports whether f starts with a field name and a colon.
func isHeaderField(f []byte) bool {
	for _, b := range f {
		if b == ':' {
			return true
		}
		if b <= ' ' || b >= 0x7f {
			return false
		}
	}
	return false
}

// hasPrefixFold reports a case-insensitive prefix match (CLITCMP).
func hasPrefixFold(b []byte, prefix string) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if toLower(b[i]) != toLower(prefix[i]) {
			return false
		}
	}
	return true
}

// Checksums computes the DCC checksums for a raw message, returning them in the
// type order dccproc -C prints (skipping ones that are not produced/valid).
// This is the offline debug path; it is the analogue of gazor.Signatures.
func Checksums(msg []byte) []Checksum {
	c := newCks()
	var fromSum, msgIDSum, recvSum *Sum
	var envFrom string
	var envFromSet bool
	seenHdr := false // C accepts a UNIX "From " line only before the first header
	h := &headerReader{msg: msg}
	for {
		f, ok := h.next()
		if !ok {
			break
		}
		switch {
		case hasPrefixFold(f, "From:"):
			s := str2ck("", f[len("From:"):])
			fromSum = &s
			seenHdr = true
			continue
		case hasPrefixFold(f, "Message-ID:"):
			s := str2ck("", f[len("Message-ID:"):])
			msgIDSum = &s
			seenHdr = true
			continue
		}
		// Envelope sender: the first UNIX "From " or Return-Path line wins.
		if !envFromSet {
			if !seenHdr {
				envFrom, envFromSet = parseUnixFrom(f)
			}
			if !envFromSet {
				envFrom, envFromSet = parseReturnPath(f)
			}
			if envFromSet {
				seenHdr = true
				continue
			}
		}
		if hasPrefixFold(f, "Received:") {
			// the last Received header wins
			s := str2ck("", f[len("Received:"):])
			recvSum = &s
			seenHdr = true
			continue
		}
		// Notice Content-Type / Content-Transfer-Encoding (sets up the body
		// transfer-encoding, charset and any multipart boundary).
		c.ckMimeHdr(f)
		seenHdr = seenHdr || isHeaderField(f)
	}
	body := h.msg
	// dccproc synthesises a checksum of "" when there is no Message-ID.
	msgIDPresent := msgIDSum != nil
	if msgIDSum == nil {
		s := str2ck("", "")
		msgIDSum = &s
	}

	// Body + fuzzy checksums (with MIME multipart / transfer-encoding / charset).
	bodySum, bodyOK, fuz1Sum, fuz1OK, fuz2Sum, fuz2OK := c.computeBody(body)

	var out []Checksum
	add := func(t CkType, s Sum, report bool) {
		out = append(out, Checksum{Type: t, Label: t.label(), Sum: s, Report: report})
	}
	// dccproc -C prints checksums in type order: env_From(2), From(3),
	// Message-ID(5), Received(6), Body(7), Fuz1(8), Fuz2(9).
	if envFromSet {
		add(CkEnvFrom, str2ck("", envFrom), true)
	}
	if fromSum != nil {
		add(CkFrom, *fromSum, true)
	}
	// A real Message-ID is reported; a synthesised empty one is not (rpt2srvr=0).
	add(CkMessageID, *msgIDSum, msgIDPresent)
	if recvSum != nil {
		add(CkReceived, *recvSum, true)
	}
	if bodyOK {
		add(CkBody, bodySum, true)
	}
	if fuz1OK {
		add(CkFuz1, fuz1Sum, true)
	}
	if fuz2OK {
		add(CkFuz2, fuz2Sum, true)
	}
	return out
}
