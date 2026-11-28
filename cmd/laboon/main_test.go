package main

import "testing"

func TestParseSize(t *testing.T) {
	for _, c := range []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"512", 512, true},
		{"4K", 4 << 10, true},
		{"64m", 64 << 20, true},
		{"2G", 2 << 30, true},
		{"17179869183G", 17179869183 << 30, true},
		{"17179869184G", 0, false},
		{"17179869185G", 0, false},
		{"18446744073709551615", 1<<64 - 1, true},
		{"18014398509481984K", 0, false},
		{"G", 0, false},
		{"-1G", 0, false},
	} {
		got, err := parseSize(c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("parseSize(%q) = %d, %v; want %d, ok %v", c.in, got, err, c.want, c.ok)
		}
	}
}
