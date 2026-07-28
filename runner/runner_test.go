package runner

import (
	"strings"
	"sync"
	"testing"
)

func TestValidateRequest(t *testing.T) {
	images := map[string]string{"alpine": "/trusted/alpine"}
	tests := []struct {
		name    string
		req     Request
		wantErr bool
	}{
		{"valid", Request{Image: "alpine", Command: "/bin/echo", Args: []string{"ok"}}, false},
		{"default image", Request{Command: "/bin/echo"}, false},
		{"relative command", Request{Image: "alpine", Command: "echo"}, true},
		{"unclean command", Request{Image: "alpine", Command: "/bin/../bin/echo"}, true},
		{"unknown image", Request{Image: "ubuntu", Command: "/bin/echo"}, true},
		{"large input", Request{Image: "alpine", Command: "/bin/cat", Input: strings.Repeat("x", MaxInputBytes+1)}, true},
		{"too many args", Request{Image: "alpine", Command: "/bin/echo", Args: make([]string, MaxArgs+1)}, true},
		{"nul argument", Request{Image: "alpine", Command: "/bin/echo", Args: []string{"bad\x00arg"}}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateRequest(test.req, images)
			if (err != nil) != test.wantErr {
				t.Fatalf("error=%v, wantErr=%v", err, test.wantErr)
			}
		})
	}
}

func TestCappedBufferDrainsAndTruncates(t *testing.T) {
	var b cappedBuffer
	payload := []byte(strings.Repeat("x", MaxOutputBytes+1234))
	n, err := b.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write() = %d, %v", n, err)
	}
	if len(b.String()) != MaxOutputBytes {
		t.Fatalf("captured %d bytes", len(b.String()))
	}
	if !b.Truncated() {
		t.Fatal("expected truncated output")
	}
}

func TestRandomIDConcurrentUnique(t *testing.T) {
	const count = 128
	ids := make(chan string, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := randomID()
			if err != nil {
				t.Errorf("randomID: %v", err)
				return
			}
			ids <- id
		}()
	}
	wg.Wait()
	close(ids)
	seen := map[string]bool{}
	for id := range ids {
		if seen[id] {
			t.Fatalf("duplicate id %s", id)
		}
		seen[id] = true
	}
}
