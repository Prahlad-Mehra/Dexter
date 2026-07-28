package protocol

// ChildConfig is the complete, deliberately small configuration sent to the
// sandbox init process over fd 3. Host credentials and cgroup paths never
// cross this boundary.
type ChildConfig struct {
	SandboxID string   `json:"sandbox_id"`
	RootFS    string   `json:"rootfs"`
	Runtime   string   `json:"runtime"`
	Command   string   `json:"command"`
	Args      []string `json:"args,omitempty"`
}

type ChildStatus struct {
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

const (
	StateReady = "ready"
	StateError = "error"
)
