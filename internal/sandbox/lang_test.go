package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/oci"
)

// Stock language-runtime images, pinned to their multi-arch index digests.
// Each runs a one-liner that prints a known string, proving the interpreter or
// VM loads and executes guest code on the host under test.
var langCases = []struct {
	name  string
	image string
	prog  string
	argv  []string
	want  string
}{
	{
		"python", "python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e",
		"/usr/local/bin/python3", []string{"python3", "-c", "print('hello ' + 'laboon')"}, "hello laboon",
	},
	{
		"php", "php:8.3-cli-alpine@sha256:b81219eb5ea552160b50778b391694647dd49b75436365358052e1cbb01359a6",
		"/usr/local/bin/php", []string{"php", "-r", "echo 'hello laboon' . PHP_EOL;"}, "hello laboon",
	},
	{
		"ruby", "ruby:3.3-alpine@sha256:6a1f01fd95af6c4664654f3db2f152e21ee9ee4af4428221f7548bbffc88ab77",
		"/usr/local/bin/ruby", []string{"ruby", "-e", "puts 'hello laboon'"}, "hello laboon",
	},
	{
		"java", "eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70",
		"/opt/java/openjdk/bin/java", []string{"java", "--version"}, "21",
	},
}

func langRoot(t *testing.T, image string) string {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	img, err := oci.Pull(context.Background(), image, oci.Options{CacheDir: filepath.Join(cache, "laboon-test", "images")})
	if err != nil {
		t.Fatal(err)
	}
	return img.Root
}

// TestLanguages runs a one-liner in each stock language-runtime image. It is
// not gated by host OS: the suite runs it on every platform, so the same image
// is exercised with a Linux, macOS, and Windows supervisor.
func TestLanguages(t *testing.T) {
	for _, c := range langCases {
		t.Run(c.name, func(t *testing.T) {
			root := langRoot(t, c.image)
			code, out, errb := runCfg(t, root, func(cfg *Config) {
				cfg.Env = []string{"PATH=/opt/java/openjdk/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
			}, c.prog, c.argv...)
			if code != 0 {
				t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errb)
			}
			if !strings.Contains(out, c.want) && !strings.Contains(errb, c.want) {
				t.Fatalf("output lacks %q:\nstdout:\n%s\nstderr:\n%s", c.want, out, errb)
			}
			if testing.Verbose() {
				t.Logf("%s", out)
			}
		})
	}
}
