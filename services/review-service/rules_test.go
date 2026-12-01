package main

import "testing"

func testEvent() *DetectionEvent {
	return &DetectionEvent{
		SatID: "SAT-01", Seq: 9, SHA256: "c020", CaptureTsMs: 1795872275344, Model: "yolov8n",
		Detections: []Detection{
			{Label: "truck", Confidence: 0.91},
			{Label: "truck", Confidence: 0.55},
			{Label: "truck", Confidence: 0.30},
			{Label: "boat", Confidence: 0.62},
			{Label: "person", Confidence: 0.80},
			{Label: "person", Confidence: 0.70},
		},
	}
}

func TestRule(t *testing.T) {
	r := ParseRule(" truck, boat ,", 0.5)
	hits := r.Matches(testEvent())
	if len(hits) != 3 {
		t.Fatalf("got %d hits, want 3 (two trucks over 0.5 and the boat)", len(hits))
	}
	if u := r.Uncertain(testEvent()); len(u) != 1 || u[0].Confidence != 0.30 {
		t.Fatalf("uncertain = %v, want the truck at 0.30", u)
	}
	if r.Matches(&DetectionEvent{Detections: []Detection{{Label: "person", Confidence: 0.99}}}) != nil {
		t.Fatal("person is not watched")
	}
}

func TestSummary(t *testing.T) {
	ev := testEvent()
	got := Summary(ev, ParseRule("truck,boat", 0.5).Matches(ev))
	want := "SAT-01 seq 9, captured 2026-11-28 13:24 UTC: 2 truck (best 0.91), 1 boat (0.62). Also seen: 2 person."
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}
