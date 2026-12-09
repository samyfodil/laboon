package sandbox

// watchHostClockSet watches nothing: Windows reports a set of its clock only
// to windows (WM_TIMECHANGE), so a host set cancels no guest timerfd.
func watchHostClockSet(func()) (stop func()) { return nil }
