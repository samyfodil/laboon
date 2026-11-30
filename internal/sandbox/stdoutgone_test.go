package sandbox

import (
	"context"
	"os"
	"testing"
)

// A guest whose stdout is a pipe nobody reads any more sees what Linux gives
// a writer to it: SIGPIPE, or EPIPE when it ignores the signal.
func TestStdoutReaderGone(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"stdoutgone"}, 128 + 13},
		{[]string{"stdoutgone", "ignore"}, 3},
	} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		r.Close()
		code, err := Run(context.Background(), guestPath(t, "stdoutgone"), Config{Args: c.args, Stdout: w})
		w.Close()
		if err != nil || code != c.code {
			t.Errorf("%v: code %d err %v, want %d", c.args, code, err, c.code)
		}
	}
}
