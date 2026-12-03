package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

// TestConcurrentRuns: runs started together in one process all finish with
// their own output; under -race, their stub window setup does not race.
func TestConcurrentRuns(t *testing.T) {
	root, prog := guestRoot(t, "hello")
	errs := make(chan error, 8)
	for i := range 8 {
		go func() {
			var out bytes.Buffer
			arg := fmt.Sprintf("run%d", i)
			code, err := Run(context.Background(), prog, Config{Args: []string{prog, arg}, Stdout: &out, Stderr: &out, RootFS: HostRoot(root)})
			if err == nil && (code != 7 || !strings.Contains(out.String(), "argv[1]="+arg+"\n")) {
				err = fmt.Errorf("%s: code = %d, out = %q", arg, code, out.String())
			}
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}
