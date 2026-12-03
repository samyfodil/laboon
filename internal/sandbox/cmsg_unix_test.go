//go:build darwin || linux

package sandbox

func cmsgControl(ctl []byte) { (&dguest{ft: newFtable()}).hostControl(ctl, 1) }
