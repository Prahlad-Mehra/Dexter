//go:build linux && amd64

package main

import (
	"strings"
	"testing"
)

func TestDecodeRequestStrict(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		wantErr bool
	}{
		{"valid", `{"image":"alpine","command":"/bin/echo","args":["ok"]}`, false},
		{"unknown field", `{"command":"/bin/echo","mount":"/"}`, true},
		{"trailing object", `{"command":"/bin/echo"} {"command":"/bin/id"}`, true},
		{"not object", `[]`, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req, err := decodeRequest(strings.NewReader(test.json))
			if (err != nil) != test.wantErr {
				t.Fatalf("request=%+v error=%v wantErr=%v", req, err, test.wantErr)
			}
		})
	}
}
