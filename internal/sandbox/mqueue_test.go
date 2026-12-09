package sandbox

import "testing"

// Each IPC namespace has one mqueue instance, on a device of its own, which
// its mounts and mq_open share; queues order, block, hand off and notify, and
// the namespace's limits in /proc/sys/fs/mqueue bound them.
func TestMqueueNamespaces(t *testing.T) { runC(t, "mqns.c", "ALL OK") }
