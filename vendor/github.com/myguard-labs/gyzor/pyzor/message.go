package pyzor

import (
	"errors"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
)

// header is one wire header, kept in an ordered slice because the signature is
// computed over the exact serialized byte sequence (insertion order matters,
// exactly like Python email.message).
type header struct {
	key, val string
}

// request is an outgoing pyzor message built as an ordered header list.
type request struct {
	headers []header
}

func (r *request) add(key, val string) { r.headers = append(r.headers, header{key, val}) }

// The operations of the protocol that gyzor uses.
const (
	opPing      = "ping"
	opCheck     = "check"
	opReport    = "report"
	opWhitelist = "whitelist"
)

// digestSpecFlat serializes the digest spec [(20,3),(60,3)] as "20,3,60,3",
// mirroring SimpleDigestSpecBasedRequest.
const digestSpecFlat = "20,3,60,3"

// newRequest builds an op request. For digest ops pass the digest; for ping it
// is "". Only report and whitelist carry the Op-Spec header.
func newRequest(op, digest string) *request {
	r := &request{}
	r.add("Op", op)
	if digest != "" {
		r.add("Op-Digest", digest)
		if op == opReport || op == opWhitelist {
			r.add("Op-Spec", digestSpecFlat)
		}
	}
	return r
}

// Thread-id ok range: [threadOKMin, 65536); 0..threadOKMin-1 reserved for server
// error replies (pyzor ThreadId).
const threadOKMin = 1024

// generateThread returns a request correlation token. It is only used to match a
// reply to its request (pyzor itself uses random.randrange), not a security value,
// so math/rand is fine.
func generateThread() int { return threadOKMin + rand.Intn(65536-threadOKMin) } // #nosec G404 -- non-security correlation id

// serialize returns the signed wire bytes. It appends Thread, PV, User, Time
// (matching ThreadedMessage.init_for_sending + Client.send order), computes the
// Sig over the strip()'d serialization, then appends Sig and the trailing blank
// line — identical to email.message.as_string().
func (r *request) serialize(acc Account, timestamp int64, thread int) []byte {
	r.add("Thread", strconv.Itoa(thread))
	r.add("PV", protoVersion)
	r.add("User", acc.Username)
	r.add("Time", strconv.FormatInt(timestamp, 10))

	signedText := r.headerString() // == as_string().strip() before Sig
	sig := signMsg(hashKey(acc.Key, acc.Username), timestamp, signedText)
	r.add("Sig", sig)

	return []byte(r.headerString() + "\n\n")
}

// headerString joins headers as "Key: Value" with "\n" (no trailing newline),
// which equals Python's msg.as_string().strip() for a header-only message.
func (r *request) headerString() string {
	var b strings.Builder
	for i, h := range r.headers {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s: %s", h.key, h.val)
	}
	return b.String()
}

const okCode = 200

// response is an answer to one request.
type response struct {
	code    int
	diag    string
	count   int // check only
	wlCount int // check only
}

// errNotOurs marks a packet that is not an answer to the request.
var errNotOurs = errors.New("skipped a packet that does not answer the request")

// parseResponse reads the answer to the op request with this thread. An error that
// is not errNotOurs means the server did answer, but not in a usable way.
func parseResponse(packet []byte, thread int, op string) (response, error) {
	fields := responseFields(packet)
	for _, k := range []string{"code", "diag", "pv", "thread"} {
		if _, ok := fields[k]; !ok {
			return response{}, fmt.Errorf("%w: no %s", errNotOurs, k)
		}
	}
	got, err := strconv.Atoi(fields["thread"])
	if err != nil {
		return response{}, fmt.Errorf("%w: thread %q", errNotOurs, fields["thread"])
	}
	r := response{diag: fields["diag"]}
	r.code, err = strconv.Atoi(fields["code"])
	// A server that could not read the thread of a request answers with one below
	// threadOKMin. That can only be an error: accepting a success would let anyone
	// who guesses the port decide the verdict.
	serverError := err == nil && r.code != okCode && got >= 0 && got < threadOKMin
	if got != thread && !serverError {
		return response{}, fmt.Errorf("%w: thread %d instead of %d", errNotOurs, got, thread)
	}
	if err != nil {
		return response{}, fmt.Errorf("invalid Code %q", fields["code"])
	}
	if op != opCheck || r.code != okCode {
		return r, nil
	}
	// pyzor reads both counts directly and fails on a missing or non-numeric one.
	if r.count, err = countField(fields, "Count"); err != nil {
		return response{}, err
	}
	if r.wlCount, err = countField(fields, "WL-Count"); err != nil {
		return response{}, err
	}
	return r, nil
}

func countField(fields map[string]string, key string) (int, error) {
	v, ok := fields[strings.ToLower(key)]
	if !ok {
		return 0, fmt.Errorf("incomplete answer: no %s", key)
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s %q", key, v)
	}
	return n, nil
}

// responseFields reads "Key: value" lines up to the first empty one. As in the
// email package that pyzor uses, the case of a key does not matter and the first of
// two equal keys counts.
func responseFields(packet []byte) map[string]string {
	fields := map[string]string{}
	for _, line := range strings.Split(string(packet), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if _, dup := fields[key]; !dup {
			fields[key] = strings.TrimSpace(val)
		}
	}
	return fields
}
