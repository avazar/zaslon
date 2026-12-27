package app

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// Report contains only explicitly selected diagnostic fields. Never pass log
// lines, raw error messages or a serialized config to Line.
type Report struct {
	body    strings.Builder
	used    int
	omitted bool
	aliases map[string]map[string]string
}

// Alias is stable only inside this report. Equivalent IPv6 spellings get the
// same label. Neither address hashes nor a mapping leave this process.
func (r *Report) Alias(kind, value string) string {
	if value == "" {
		return "-"
	}
	if kind == "IP" {
		if a, err := netip.ParseAddr(value); err == nil {
			value = a.WithZone("").String()
		}
	}
	if r.aliases == nil {
		r.aliases = make(map[string]map[string]string)
	}
	m := r.aliases[kind]
	if m == nil {
		m = make(map[string]string)
		r.aliases[kind] = m
	}
	if m[value] == "" {
		m[value] = fmt.Sprintf("%s-%d", kind, len(m)+1)
	}
	return m[value]
}

// Budget the encoded draft URL, including non-ASCII text. Keep complete lines
// and reserve room for the omission marker and closing code fence.
func (r *Report) Line(format string, args ...any) {
	line := fmt.Sprintf(format, args...) + "\n"
	n := len(url.QueryEscape(line))
	if r.used+n > 7400 {
		r.omitted = true
		return
	}
	r.body.WriteString(line)
	r.used += n
}

func (r *Report) Body() string {
	end := "```\n"
	if r.omitted {
		end = "...\n" + end
	}
	return r.body.String() + end
}

func ReportURL(body string) string {
	return RepoURL + "/issues/new?" + url.Values{"body": {body}}.Encode()
}
