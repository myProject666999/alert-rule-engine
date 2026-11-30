package alertrule

import (
	"sort"
	"strconv"
	"strings"
)

const (
	// AlertNameLabel is the synthetic label that carries an alert's name.
	// It is derived from the rule name unless the rule supplies its own
	// value in Rule.Labels (rule labels win on conflict).
	AlertNameLabel = "alertname"

	// MetricNameLabel is the conventional label used to carry a series'
	// metric name. A selector such as `queue_depth{...}` is rewritten to a
	// matcher on this label.
	MetricNameLabel = "__name__"
)

func cloneLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func sortedLabelKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// labelKey produces a canonical, unambiguous representation of a label set.
// It is used as a map key for alert identity and grouping. Length prefixes
// make the encoding injective even when label names or values contain the
// separator characters.
func labelKey(m map[string]string) string {
	keys := sortedLabelKeys(m)
	var b strings.Builder
	for _, k := range keys {
		v := m[k]
		b.WriteString(strconv.Itoa(len(k)))
		b.WriteByte(':')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(strconv.Itoa(len(v)))
		b.WriteByte(':')
		b.WriteString(v)
		b.WriteByte(';')
	}
	return b.String()
}
