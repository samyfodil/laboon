//go:build darwin || linux || windows

package sandbox

// epMaxEvents bounds the maxevents argument to epoll_wait/epoll_pwait. The
// Linux kernel's own ceiling (INT_MAX/sizeof) is far larger, but this is
// already beyond any real fd set; servers size maxevents to their open-file
// limit (redis passes ~10000).
const epMaxEvents = 1 << 20
