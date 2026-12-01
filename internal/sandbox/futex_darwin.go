package sandbox

func init() {
	regSys(lcFutex, func(g *dguest, a [6]uint64) int64 { return g.futex.serve(g, a) })
}
