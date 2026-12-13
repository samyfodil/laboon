package oci

import (
	"archive/tar"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// motdImage is a linux/amd64 image whose /etc/motd holds motd.
func motdImage(t *testing.T, motd string) v1.Image {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, mkLayer(t, ent{"etc/motd", motd, tar.TypeReg, 0o644}))
	if err != nil {
		t.Fatal(err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf.OS, cf.Architecture = "linux", "amd64"
	if img, err = mutate.ConfigFile(img, cf); err != nil {
		t.Fatal(err)
	}
	return img
}

// source is a registry serving images under prefix, counting the requests it
// gets; h, when set, answers in its place.
type source struct {
	srv    *httptest.Server
	prefix string
	hits   atomic.Int64
	reg    http.Handler
	h      http.HandlerFunc
}

func newSource(t *testing.T, path string) *source {
	t.Helper()
	s := &source{reg: registry.New()}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if s.h != nil {
			s.h(w, r)
			return
		}
		s.reg.ServeHTTP(w, r)
	}))
	t.Cleanup(s.srv.Close)
	s.prefix = strings.TrimPrefix(s.srv.URL, "http://") + "/" + path
	return s
}

func (s *source) push(t *testing.T, ref string, img v1.Image) {
	t.Helper()
	r, err := name.ParseReference(s.prefix + "/" + ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, img); err != nil {
		t.Fatal(err)
	}
}

func readMotd(t *testing.T, img *Image) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(img.Root, "etc", "motd"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestPullSources pulls an official image from the first of its sources that
// serves it: one that limits requests and one that lacks it pass the pull on,
// and the image is cached under the name asked for, offline afterwards.
func TestPullSources(t *testing.T) {
	limited := newSource(t, "library")
	limited.h = func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "TOOMANYREQUESTS", http.StatusTooManyRequests)
	}
	empty := newSource(t, "docker/library")
	mirror := newSource(t, "mirror")
	mirror.push(t, "alpine:3.20", motdImage(t, "mirror"))

	opt := Options{CacheDir: t.TempDir(), Arch: "amd64", Sources: []string{limited.prefix, empty.prefix, mirror.prefix}}
	img, err := Pull(context.Background(), "alpine:3.20", opt)
	if err != nil {
		t.Fatal(err)
	}
	if got := readMotd(t, img); got != "mirror" {
		t.Fatalf("motd = %q", got)
	}
	if img.Ref != "alpine:3.20" || img.Source != mirror.prefix+"/alpine:3.20" {
		t.Fatalf("Ref %q Source %q", img.Ref, img.Source)
	}
	if limited.hits.Load() == 0 || empty.hits.Load() == 0 {
		t.Fatalf("sources before the mirror asked %d and %d times", limited.hits.Load(), empty.hits.Load())
	}

	for _, s := range []*source{limited, empty, mirror} {
		s.srv.Close()
	}
	again, err := Pull(context.Background(), "alpine:3.20", Options{CacheDir: opt.CacheDir, Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	if again.Digest != img.Digest || again.Source != img.Source {
		t.Fatalf("cached: %+v, pulled: %+v", again, img)
	}
	got, err := Local("library/alpine:3.20", Options{CacheDir: opt.CacheDir, Arch: "amd64"})
	if err != nil || got.Digest != img.Digest {
		t.Fatalf("Local: %v %+v", err, got)
	}
}

// TestPullSourcesAllFail reports every source's error.
func TestPullSourcesAllFail(t *testing.T) {
	a, b := newSource(t, "a"), newSource(t, "b")
	_, err := Pull(context.Background(), "alpine:3.20", Options{CacheDir: t.TempDir(), Arch: "amd64", Sources: []string{a.prefix, b.prefix}})
	if err == nil {
		t.Fatal("pulled an image no source has")
	}
	for _, s := range []*source{a, b} {
		if !strings.Contains(err.Error(), s.prefix+"/alpine:3.20") {
			t.Errorf("error lacks %s: %v", s.prefix, err)
		}
	}
}

// TestPullSourcesDigest takes an image pinned by digest only from a source
// whose manifest has that digest.
func TestPullSourcesDigest(t *testing.T) {
	want := motdImage(t, "pinned")
	d, err := want.Digest()
	if err != nil {
		t.Fatal(err)
	}
	liar := newSource(t, "library")
	liar.push(t, "alpine:other", motdImage(t, "other"))
	liar.h = func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = strings.Replace(r.URL.Path, "/manifests/"+d.String(), "/manifests/other", 1)
		liar.reg.ServeHTTP(w, r)
	}
	good := newSource(t, "mirror")
	good.push(t, "alpine:3.20", want)

	img, err := Pull(context.Background(), "alpine@"+d.String(), Options{CacheDir: t.TempDir(), Arch: "amd64", Sources: []string{liar.prefix, good.prefix}})
	if err != nil {
		t.Fatal(err)
	}
	if got := readMotd(t, img); got != "pinned" || img.Source != good.prefix+"/alpine@"+d.String() {
		t.Fatalf("motd %q from %s", got, img.Source)
	}
	if liar.hits.Load() == 0 {
		t.Fatal("the first source was never asked")
	}
}

// TestPullSourcesNamedRegistry pulls an image that names its registry, or a
// Docker Hub image that is not an official one, from there alone.
func TestPullSourcesNamedRegistry(t *testing.T) {
	src := newSource(t, "library")
	home := newSource(t, "org")
	home.push(t, "app:1", motdImage(t, "home"))
	img, err := Pull(context.Background(), home.prefix+"/app:1", Options{CacheDir: t.TempDir(), Arch: "amd64", Sources: []string{src.prefix}})
	if err != nil {
		t.Fatal(err)
	}
	if readMotd(t, img) != "home" || src.hits.Load() != 0 {
		t.Fatalf("source asked %d times", src.hits.Load())
	}
}

func TestOfficial(t *testing.T) {
	for ref, want := range map[string]bool{
		"alpine":                        true,
		"alpine:3.20":                   true,
		"alpine@sha256:00":              true,
		"library/alpine:3.20":           true,
		"bitnami/redis":                 false,
		"docker.io/library/alpine:3.20": false,
		"ghcr.io/x/y:1":                 false,
		"localhost:5000/alpine":         false,
		"library/a/b":                   false,
	} {
		if got := official(ref); got != want {
			t.Errorf("official(%q) = %v, want %v", ref, got, want)
		}
	}
}
