package sandbox

// setStackLimit is a setrlimit of RLIMIT_STACK on g's process, which its
// stub asks for as its stack grows.
func (g *dguest) setStackLimit(uint64) {}
