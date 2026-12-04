//go:build linux || windows

package sandbox

// fileNameID is the id /proc/<pid>/maps lists a mapping of d by, the same
// for every mapping of one file. g.mp.mu held.
func (g *dguest) fileNameID(d *dfile) uint64 {
	fn := fileName{path: d.name()}
	fn.dev, fn.ino = g.ident(d)
	m := g.mp
	id, ok := m.nameID[fn]
	if !ok {
		id = uint64(len(m.names)) + 1
		m.names[id], m.nameID[fn] = fn, id
	}
	return id
}
