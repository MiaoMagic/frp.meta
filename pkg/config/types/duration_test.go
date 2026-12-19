package types

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDurationUnmarshalString(t *testing.T) {
	var d Duration
	if err := d.UnmarshalString("30m"); err != nil {
		t.Fatalf("UnmarshalString: %v", err)
	}
	if d.Duration != 30*time.Minute {
		t.Fatalf("expected 30m, got %v", d.Duration)
	}
	if d.String() != "30m" {
		t.Fatalf("expected original string preserved, got %q", d.String())
	}
}

func TestDurationUnmarshalStringSeconds(t *testing.T) {
	var d Duration
	if err := d.UnmarshalString("90"); err != nil {
		t.Fatalf("UnmarshalString: %v", err)
	}
	if d.Duration != 90*time.Second {
		t.Fatalf("expected 90s, got %v", d.Duration)
	}
}

func TestDurationUnmarshalJSON(t *testing.T) {
	var d Duration
	if err := json.Unmarshal([]byte(`"12h"`), &d); err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if d.Duration != 12*time.Hour {
		t.Fatalf("expected 12h, got %v", d.Duration)
	}

	var n Duration
	if err := json.Unmarshal([]byte(`60`), &n); err != nil {
		t.Fatalf("UnmarshalJSON number: %v", err)
	}
	if n.Duration != time.Minute {
		t.Fatalf("expected 1m from number, got %v", n.Duration)
	}
}

func TestDurationMarshalJSON(t *testing.T) {
	d := NewDuration(5 * time.Minute)
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	if string(b) != `"5m0s"` {
		t.Fatalf("unexpected marshal output: %s", b)
	}
}

func TestDurationInvalid(t *testing.T) {
	var d Duration
	if err := d.UnmarshalString("bogus"); err == nil {
		t.Fatal("expected error for invalid duration")
	}
}
