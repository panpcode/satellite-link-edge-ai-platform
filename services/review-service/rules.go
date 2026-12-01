package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type Detection struct {
	Label      string    `json:"label"`
	Confidence float64   `json:"confidence"`
	Box        []float64 `json:"box"`
}

type DetectionEvent struct {
	SatID       string      `json:"sat_id"`
	Seq         uint64      `json:"seq"`
	SHA256      string      `json:"sha256"`
	CaptureTsMs int64       `json:"capture_ts_ms"`
	ObjectURI   string      `json:"object_uri"`
	Model       string      `json:"model"`
	Detections  []Detection `json:"detections"`
}

// Rule decides which images an operator has to look at: any watched label
// detected with at least MinConfidence.
type Rule struct {
	Watch         map[string]bool
	MinConfidence float64
}

func ParseRule(labels string, minConf float64) Rule {
	r := Rule{Watch: map[string]bool{}, MinConfidence: minConf}
	for _, l := range strings.Split(labels, ",") {
		if l = strings.TrimSpace(l); l != "" {
			r.Watch[l] = true
		}
	}
	return r
}

func (r Rule) Matches(ev *DetectionEvent) []Detection {
	var hits []Detection
	for _, d := range ev.Detections {
		if r.Watch[d.Label] && d.Confidence >= r.MinConfidence {
			hits = append(hits, d)
		}
	}
	return hits
}

// Uncertain returns watched labels the model saw below MinConfidence. They do
// not create a report, but the operator should see them in one.
func (r Rule) Uncertain(ev *DetectionEvent) []Detection {
	var out []Detection
	for _, d := range ev.Detections {
		if r.Watch[d.Label] && d.Confidence < r.MinConfidence {
			out = append(out, d)
		}
	}
	return out
}

// Summary is the text the operator reads first.
// Example: "SAT-01 seq 9, captured 2026-11-28 13:24 UTC: 2 truck (best 0.91), 1 boat (0.62). Also seen: 4 person."
func Summary(ev *DetectionEvent, hits []Detection) string {
	watched := countByLabel(hits)
	var others []Detection
	for _, d := range ev.Detections {
		if _, ok := watched[d.Label]; !ok {
			others = append(others, d)
		}
	}
	captured := time.UnixMilli(ev.CaptureTsMs).UTC().Format("2006-01-02 15:04 MST")
	var b strings.Builder
	fmt.Fprintf(&b, "%s seq %d, captured %s: %s.", ev.SatID, ev.Seq, captured, describe(watched, true))
	if len(others) > 0 {
		fmt.Fprintf(&b, " Also seen: %s.", describe(countByLabel(others), false))
	}
	return b.String()
}

type labelCount struct {
	n    int
	best float64
}

func countByLabel(ds []Detection) map[string]labelCount {
	m := map[string]labelCount{}
	for _, d := range ds {
		c := m[d.Label]
		c.n++
		c.best = max(c.best, d.Confidence)
		m[d.Label] = c
	}
	return m
}

func describe(m map[string]labelCount, withConf bool) string {
	labels := make([]string, 0, len(m))
	for l := range m {
		labels = append(labels, l)
	}
	sort.Slice(labels, func(i, j int) bool {
		if m[labels[i]].n != m[labels[j]].n {
			return m[labels[i]].n > m[labels[j]].n
		}
		return labels[i] < labels[j]
	})
	parts := make([]string, len(labels))
	for i, l := range labels {
		c := m[l]
		switch {
		case !withConf:
			parts[i] = fmt.Sprintf("%d %s", c.n, l)
		case c.n == 1:
			parts[i] = fmt.Sprintf("1 %s (%.2f)", l, c.best)
		default:
			parts[i] = fmt.Sprintf("%d %s (best %.2f)", c.n, l, c.best)
		}
	}
	return strings.Join(parts, ", ")
}
