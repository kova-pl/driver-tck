package contract

import (
	"os"
	"testing"
)

func TestFDAuditCountsLiveDescriptor(t *testing.T) {
	before := countFDs()
	if before < 0 {
		t.Skip("descriptor enumeration is unavailable")
	}
	file, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if open := countFDs(); open != before+1 {
		t.Fatalf("open descriptor count = %d, want %d", open, before+1)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if after := countFDs(); after != before {
		t.Fatalf("closed descriptor count = %d, want %d", after, before)
	}
}
