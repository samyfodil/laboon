package hostfs

// nlinkFloor is the least link count a stat reports: a live object has at
// least one, and the host may carry no count.
const nlinkFloor = 1
