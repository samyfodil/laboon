package sandbox

import (
	"context"
	_ "embed"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samyfodil/laboon/oci"
)

// A trivial framework-dependent .NET console assembly (IL, architecture
// neutral) built once with the SDK. The test reconstructs it in the guest and
// runs it on the much lighter runtime image, exercising the CLR (JIT, GC,
// managed execution) without the memory weight of an in-guest SDK build.
//
//go:embed testdata/dotnet/app.dll
var dotnetDLL []byte

//go:embed testdata/dotnet/app.runtimeconfig.json
var dotnetCfg []byte

//go:embed testdata/dotnet/app.deps.json
var dotnetDeps []byte

func dotnetRunScript() string {
	b := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("export HOME=/tmp DOTNET_gcServer=0 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1; "+
		"cd /tmp && printf %%s '%s' | base64 -d > app.dll && printf %%s '%s' | base64 -d > app.runtimeconfig.json && "+
		"printf %%s '%s' | base64 -d > app.deps.json && dotnet /tmp/app.dll",
		b(dotnetDLL), b(dotnetCfg), b(dotnetDeps))
}

// Stock language-runtime images, pinned to their multi-arch index digests. The
// interpreted runtimes execute a one-liner; the compiled languages compile a
// source file and run the result; .NET runs a prebuilt assembly on the CLR, so
// each case proves the toolchain and runtime execute guest code on the host
// under test, not merely load.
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
		"perl", "perl:5-slim@sha256:1b500c610b187a01cef2d50fe6b589dfb43e1d677a7ca9b4111df08ed5422946",
		"/usr/local/bin/perl", []string{"perl", "-e", "print \"hello laboon\\n\""}, "hello laboon",
	},
	{
		// Compile a class with javac, then run it on the JVM.
		"java", "eclipse-temurin:21-jdk-alpine@sha256:c07bb82e004a166b5d3d63b84ad70e2e822f228505e2e0c0b8dfdc2890d22f13",
		"/bin/sh", []string{"sh", "-c", `cd /tmp && printf '%s' 'public class H{public static void main(String[] a){System.out.println("hello laboon");}}' > H.java && javac H.java && java H`}, "hello laboon",
	},
	{
		// Compile a binary with rustc, then run it.
		"rust", "rust:1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32",
		"/bin/sh", []string{"sh", "-c", `printf '%s' 'fn main(){println!("hello laboon");}' > /tmp/h.rs && rustc /tmp/h.rs -o /tmp/h && /tmp/h`}, "hello laboon",
	},
	{
		// Run a prebuilt managed assembly on the .NET runtime.
		"dotnet", "mcr.microsoft.com/dotnet/runtime:8.0@sha256:21b0f8ba67bef2f121781d17a8e21956aeaa2d8da8e4b5db0da1ea8f91e2b6a1",
		"/bin/sh", []string{"sh", "-c", dotnetRunScript()}, "hello laboon",
	},
}

func langRoot(t *testing.T, image string) *oci.Image {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	img, err := oci.Pull(context.Background(), image, oci.Options{CacheDir: filepath.Join(cache, "laboon-test", "images")})
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// TestLanguages runs a program in each stock language-runtime image. It is not
// gated by host OS: the suite runs it on every platform, so the same image is
// exercised with a Linux, macOS, and Windows supervisor.
func TestLanguages(t *testing.T) {
	for _, c := range langCases {
		t.Run(c.name, func(t *testing.T) {
			img := langRoot(t, c.image)
			env := append([]string(nil), img.Config.Env...)
			if !hasEnvKey(env, "HOME") {
				env = append(env, "HOME=/root")
			}
			code, out, errb := runCfg(t, img.Root, func(cfg *Config) {
				cfg.Env = env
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

func hasEnvKey(env []string, key string) bool {
	for _, e := range env {
		if strings.HasPrefix(e, key+"=") {
			return true
		}
	}
	return false
}
