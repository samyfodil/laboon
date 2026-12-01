package hostfs

// namesExact reports whether each directory below dir has one path only:
// where its names are case-sensitive. NTFS reaches an object by its 8.3
// short name too, but the walk checks a name shaped like one against its
// directory's listing (below), so only the name it lists reaches it.
func namesExact(dir string) bool { return CaseSensitive(dir) }
