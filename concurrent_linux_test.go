package laboon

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
	prog := buildGuest(t, "hello", "testdata/hello.c")
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			var out bytes.Buffer
			code, err := Run(context.Background(), prog, WithArgs("world"), WithStdout(&out))
			if err == nil && (code != 7 || !strings.Contains(out.String(), "argv[1]=world")) {
				err = fmt.Errorf("code = %d, out = %q", code, out.String())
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
