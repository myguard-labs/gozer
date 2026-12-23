package razor

import (
	"fmt"
	"sort"
	"strings"
)

// findsimilar ports Razor2::String::findsimilar. status: 0 = different keys
// (perl returns ()), 1 = identical keys+values (perl returns (1)), 2 = same keys
// but some differing values (perl returns \%same,\@diff). On status 2, both holds
// shared values with "?" for differing keys, and diff lists the differing keys.
func findsimilar(a, b map[string]string) (both map[string]string, diff []string, status int) {
	if len(a) != len(b) {
		return nil, nil, 0
	}
	both = map[string]string{}
	keys := make([]string, 0, len(a))
	for k := range a {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		bv, ok := b[k]
		if !ok {
			return nil, nil, 0
		}
		if bv == a[k] {
			both[k] = a[k]
		} else {
			both[k] = "?"
			diff = append(diff, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			return nil, nil, 0
		}
	}
	if len(diff) == 0 {
		return nil, nil, 1
	}
	return both, diff, 2
}

// toBatchedQuery ports Razor2::String::to_batched_query. queries is the ordered
// list of query maps; bql/bqs cap each batch by line count / KB (0 = no limit);
// novar disables variable batching (our only caller, obj2queries, passes true).
func toBatchedQuery(queries []map[string]string, bql, bqs int, novar bool) []string {
	if len(queries) == 0 {
		return nil
	}
	var out []string
	var last map[string]string
	var line strings.Builder
	linecnt := 0
	batchmode := 0

	for _, cur := range queries {
		// message blob (report/revoke): emit as its own batch immediately
		if msg, ok := cur["message"]; ok {
			tmp := map[string]string{}
			for k, v := range cur {
				if k != "message" {
					tmp[k] = v
				}
			}
			l := "-" + makesis(tmp)
			l = strings.TrimSuffix(l, "\r\n")
			l += "&message=*\r\n" + msg + "\r\n.\r\n"
			out = append(out, l)
			continue
		}

		if last == nil {
			last = cur
			continue
		}
		if batchmode == 0 {
			both, diff, status := findsimilar(last, cur)
			if status == 2 && !novar {
				batchmode = 2
				line.Reset()
				line.WriteString("-" + makesisNue(both))
				line.WriteString(joinDiff(last, diff) + "\r\n")
				line.WriteString(joinDiff(cur, diff) + "\r\n")
				last = both
				linecnt = 2
			} else {
				batchmode = 1
				line.Reset()
				line.WriteString("-" + makesis(last))
				line.WriteString(makesisNue(cur))
				linecnt = 2
			}
			continue
		}
		// in batchmode
		var diff []string
		var status int
		if batchmode == 2 {
			_, diff, status = findsimilar(last, cur)
		}
		if (bqs > 0 && line.Len() > bqs*1024) ||
			(bql > 0 && linecnt >= bql) ||
			(batchmode == 2 && status != 2) {
			batchmode = 0
			line.WriteString(".\r\n")
			out = append(out, line.String())
			last = cur
		} else {
			if batchmode == 2 {
				line.WriteString(joinDiff(cur, diff) + "\r\n")
			} else {
				line.WriteString(makesisNue(cur))
			}
			linecnt++
		}
	}

	if batchmode != 0 {
		line.WriteString(".\r\n")
		out = append(out, line.String())
	} else if last != nil {
		out = append(out, makesis(last))
	}
	return out
}

func joinDiff(q map[string]string, diff []string) string {
	vals := make([]string, len(diff))
	for i, k := range diff {
		vals[i] = q[k]
	}
	return strings.Join(vals, ",")
}

// maxReplyKeys caps the keys in the template line of a batched reply. Every row
// copies the whole template, so an uncapped template times an uncapped row count
// turns a few KB on the wire into gigabytes. Real replies use one or two keys.
const maxReplyKeys = 64

// maxInfoRows caps the rows of a reply that does not answer counted queries:
// server lists and the server state (about 30 rows on the live service).
const maxInfoRows = 1024

// batchRows returns how many reply rows a batch built by toBatchedQuery asks
// for: one per query line. A message upload and a single query get one row.
func batchRows(batch string) int {
	if !strings.HasPrefix(batch, "-") || strings.Contains(batch, "&message=*\r\n") {
		return 1
	}
	return strings.Count(batch, "\r\n") - 1 // minus the ".\r\n" terminator
}

// fromBatchedQuery ports Razor2::String::from_batched_query: expand a batched
// response back into individual query maps. Handles the leading-"-" template
// form ("?"-valued variable keys), the "*" message form, and plain sis lines.
// A reply with more than maxRows rows or an oversized template is an error, and
// both limits apply before any row is expanded.
func fromBatchedQuery(s string, maxRows int) ([]map[string]string, error) {
	s = strings.TrimSuffix(s, ".\r\n")
	fq, rq := s, ""
	if strings.HasPrefix(s, "-") {
		if i := strings.Index(s, "\r\n"); i >= 0 {
			fq = s[1:i]
			rq = s[i+2:]
		}
	}
	if n := strings.Count(fq, "&") + 1; n > maxReplyKeys {
		return nil, fmt.Errorf("server reply has %d fields in one line, limit %d", n, maxReplyKeys)
	}
	n := strings.Count(rq, "\r\n")
	if rq != "" && !strings.HasSuffix(rq, "\r\n") {
		n++ // the last row has no line end
	}
	if !strings.ContainsAny(fq, "?*") {
		n++ // the first line is a row too
	}
	if n > maxRows {
		return nil, fmt.Errorf("server reply has %d rows, want at most %d", n, maxRows)
	}

	var out []map[string]string
	switch {
	case strings.Contains(fq, "?"):
		template := map[string]string{}
		var seq []string
		for _, pair := range strings.Split(fq, "&") {
			k, v, _ := strings.Cut(pair, "=")
			if v == "?" {
				seq = append(seq, k)
			} else {
				template[k] = uriUnescape(v)
			}
		}
		for _, ln := range splitCRLF(rq) {
			vals := strings.Split(ln, ",")
			m := map[string]string{}
			for k, v := range template {
				m[k] = v
			}
			for i, k := range seq {
				if i < len(vals) {
					m[k] = vals[i]
				}
			}
			out = append(out, m)
		}
	case strings.Contains(fq, "*"):
		q := parsesis(fq)
		for k, v := range q {
			if v == "*" {
				q[k] = rq
				break
			}
		}
		out = append(out, q)
	default:
		out = append(out, parsesis(fq))
		for _, ln := range splitCRLF(rq) {
			if n := strings.Count(ln, "&") + 1; n > maxReplyKeys {
				return nil, fmt.Errorf("server reply has %d fields in one line, limit %d", n, maxReplyKeys)
			}
			out = append(out, parsesis(ln))
		}
	}
	return out, nil
}

// splitCRLF mimics perl `split /\r\n/`: trailing empty fields removed.
func splitCRLF(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, "\r\n")
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}
