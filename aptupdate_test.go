package laboon

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/filesystems/hostfs"
	"github.com/samyfodil/laboon/oci"
)

// apt-get update works over a root composed of a Debian image and a DiskFS
// top: its _apt downloads fchmod the temporary files they make there.
func TestAptUpdateOverDiskFS(t *testing.T) {
	if os.Getenv("LABOON_NET_TESTS") == "" {
		t.Skip("set LABOON_NET_TESTS=1 to pull from Docker Hub and reach deb.debian.org")
	}
	ctx := context.Background()
	img, err := oci.Pull(ctx, "debian:12", oci.Options{})
	if err != nil {
		t.Fatal(err)
	}
	root := Overlay(ReadOnly(hostfs.RootfsDir(img.Root)), NewDiskFS(t.TempDir()))
	var out bytes.Buffer
	code, err := Run(ctx, "/usr/bin/apt-get", WithArgs("update"),
		WithMount("/", root), WithNet(), WithAllowDomains("deb.debian.org"),
		WithStdout(&out), WithStderr(&out))
	if err != nil || code != 0 || strings.Contains(out.String(), "E: ") {
		t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
	}
}
