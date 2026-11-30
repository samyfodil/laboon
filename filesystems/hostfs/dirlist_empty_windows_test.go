package hostfs

import (
	"testing"

	"golang.org/x/sys/windows"
)

// TestListDirEmpty: a directory with no entries at all answers its first query
// with ERROR_FILE_NOT_FOUND, which lists as empty; any other error stays one.
func TestListDirEmpty(t *testing.T) {
	calls := 0
	ents, err := listDir(func(class uint32, buf []byte) error {
		calls++
		if class != windows.FileIdBothDirectoryRestartInfo {
			t.Errorf("first query class = %d, want the restart class", class)
		}
		return windows.ERROR_FILE_NOT_FOUND
	})
	if err != nil || len(ents) != 0 || calls != 1 {
		t.Fatalf("empty directory listed %v, %v after %d queries", ents, err, calls)
	}
	if _, err := listDir(func(uint32, []byte) error { return windows.ERROR_ACCESS_DENIED }); err != windows.ERROR_ACCESS_DENIED {
		t.Fatalf("a denied listing returned %v", err)
	}
}
