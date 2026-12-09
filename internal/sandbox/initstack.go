package sandbox

import "crypto/rand"

// layoutStack lays out argc, argv, envp and auxv below top, as the kernel
// does for execve, and returns the stack pointer and the bytes from it to top.
// auxv holds the caller's entries; AT_PLATFORM, AT_RANDOM and AT_EXECFN (the
// filename execve was given, execfn), which point into the block, are added
// here.
func layoutStack(top uint64, args, env []string, execfn, plat string, auxv []uint64) (uint64, []byte) {
	var strs []byte
	var argOff, envOff []int
	for _, a := range args {
		argOff = append(argOff, len(strs))
		strs = append(append(strs, a...), 0)
	}
	for _, e := range env {
		envOff = append(envOff, len(strs))
		strs = append(append(strs, e...), 0)
	}
	execOff := len(strs)
	strs = append(append(strs, execfn...), 0)
	platOff := len(strs)
	strs = append(append(strs, plat...), 0)

	strBase := (top - uint64(len(strs))) &^ 15
	random := strBase - 16

	var vec []uint64
	vec = append(vec, uint64(len(argOff)))
	for _, o := range argOff {
		vec = append(vec, strBase+uint64(o))
	}
	vec = append(vec, 0)
	for _, o := range envOff {
		vec = append(vec, strBase+uint64(o))
	}
	vec = append(vec, 0)
	vec = append(vec, auxv...)
	vec = append(vec,
		15, strBase+uint64(platOff), // AT_PLATFORM
		25, random, // AT_RANDOM
		31, strBase+uint64(execOff), // AT_EXECFN
		0, 0) // AT_NULL

	sp := (random - uint64(len(vec))*8) &^ 15
	buf := make([]byte, top-sp)
	for i, v := range vec {
		putU64(buf[i*8:], v)
	}
	rand.Read(buf[random-sp : random-sp+16])
	copy(buf[strBase-sp:], strs)
	return sp, buf
}

// stackExpand is the room setup_arg_pages leaves below the argument pages in
// the initial stack's VMA.
const stackExpand = 128 << 10

// initialStack is how large Linux makes a new program's stack VMA, in pages
// of page bytes, when its strings (stackStrings) take strs bytes, under a
// stack limit of rlim: their pages and stackExpand below them, within the
// limit (setup_arg_pages), or as far down as its start's pointers and auxv
// reach (stackNeed), which the kernel writes there growing it.
func initialStack(strs, need, rlim, page uint64) uint64 {
	up := func(v uint64) uint64 { return (v + page - 1) &^ (page - 1) }
	n := up(8 + strs)
	return max(up(need), min(n+stackExpand, max(n, rlim&^(page-1))))
}

// stackStrings is how many bytes an exec's strings take at the stack's top:
// argv's, the environment's and the filename's, each with its NUL.
func stackStrings(argv, env []string, execfn string) uint64 {
	n := uint64(len(execfn) + 1)
	for _, s := range append(argv, env...) {
		n += uint64(len(s) + 1)
	}
	return n
}

// stackNeed bounds how many bytes layoutStack lays out for argv, env and
// execfn with an auxv of the most entries any exec passes.
func stackNeed(argv, env []string, execfn, plat string) uint64 {
	_, b := layoutStack(1<<40, argv, env, execfn, plat, make([]uint64, 64))
	return uint64(len(b))
}

// argLimit is how many bytes execve's strings and the pointers to them may
// take under a stack limit of rlim, as bprm_stack_limits allows them: a
// quarter of the limit, no more than three quarters of _STK_LIM, no less
// than ARG_MAX.
func argLimit(rlim uint64) int { return int(max(min(6<<20, rlim/4), 128<<10)) }

// checkArgs fails an exec with E2BIG when a string of argv or env reaches
// MAX_ARG_STRLEN or, with execfn, they and their pointers exceed limit.
func checkArgs(argv, env []string, execfn string, limit int) lxErrno {
	total := len(execfn) + 1
	for _, a := range append(argv, env...) {
		if len(a) >= maxArgStrlen {
			return lxE2BIG
		}
		total += len(a) + 1 + 8
	}
	if total > limit {
		return lxE2BIG
	}
	return 0
}

func putU64(b []byte, v uint64) {
	for i := range 8 {
		b[i] = byte(v >> (8 * i))
	}
}
