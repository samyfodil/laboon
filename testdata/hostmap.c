// hostmap: a host-backed file is mapped from the host's own object (shared
// coherence, private copy-on-write), reports its holes, punches and reserves
// storage, syncs, and toggles O_APPEND on its open file description; a
// read-only mount refuses a shared writable mapping. A file with no host object
// (/m) keeps the same fallocate and SEEK_DATA/SEEK_HOLE contract.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static void shared_map(void) {
	int fd = open("/w/f", O_RDWR);
	CHECK(fd >= 0, "open /w/f errno=%d", errno);
	char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(m != MAP_FAILED, "mmap shared errno=%d", errno);
	if (m == MAP_FAILED)
		return;
	CHECK(m[0] == 'A' && m[8191] == 'A', "shared content %c %c", m[0], m[8191]);
	m[1] = 'M';
	CHECK(msync(m, 8192, MS_SYNC) == 0, "msync errno=%d", errno);
	int other = open("/w/f", O_RDWR);
	char c = 0;
	CHECK(pread(other, &c, 1, 1) == 1 && c == 'M', "store not seen by read: %c", c);
	CHECK(pwrite(other, "W", 1, 4096) == 1, "pwrite errno=%d", errno);
	CHECK(m[4096] == 'W', "write not seen by mapping: %c", m[4096]);
	close(other);
	munmap(m, 8192);
	close(fd);
}

// host_writer: a write the host makes to the file reaches the guest's shared
// mapping, and the mapping's stores reach the host file, while it is mapped.
// The host writes when it reads MAPPED and answers on stdin.
static void host_writer(void) {
	int fd = open("/w/h", O_RDWR);
	CHECK(fd >= 0, "open /w/h errno=%d", errno);
	char *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(m != MAP_FAILED, "mmap shared errno=%d", errno);
	if (m == MAP_FAILED)
		return;
	CHECK(m[100] == 'h', "host file content %c", m[100]);
	m[200] = 'G';
	printf("MAPPED\n");
	fflush(stdout);
	char c = 0;
	CHECK(read(0, &c, 1) == 1 && c == 'w', "host answer %c errno=%d", c, errno);
	CHECK(m[100] == 'H', "host write not seen by the mapping: %c", m[100]);
	munmap(m, 4096);
	close(fd);
}

static void private_map(void) {
	int fd = open("/w/f", O_RDONLY);
	char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	CHECK(m != MAP_FAILED, "mmap private errno=%d", errno);
	if (m == MAP_FAILED)
		return;
	m[2] = 'P';
	char c = 0;
	CHECK(pread(fd, &c, 1, 2) == 1 && c == 'A', "private store reached the file: %c", c);
	munmap(m, 8192);
	close(fd);
}

static void holes(const char *path) {
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	CHECK(ftruncate(fd, 1 << 20) == 0, "ftruncate errno=%d", errno);
	char buf[8192];
	memset(buf, 'D', sizeof buf);
	CHECK(pwrite(fd, buf, sizeof buf, 512 << 10) == sizeof buf, "pwrite errno=%d", errno);
	off_t d = lseek(fd, 0, SEEK_DATA);
	CHECK(d >= 0 && d <= (512 << 10), "SEEK_DATA 0 = %lld errno=%d", (long long)d, errno);
	off_t h = lseek(fd, d, SEEK_HOLE);
	CHECK(h > d && h <= (1 << 20), "SEEK_HOLE %lld = %lld", (long long)d, (long long)h);
	errno = 0;
	CHECK(lseek(fd, 1 << 20, SEEK_DATA) == -1 && errno == ENXIO, "SEEK_DATA at end errno=%d", errno);
	errno = 0;
	CHECK(lseek(fd, 1 << 20, SEEK_HOLE) == -1 && errno == ENXIO, "SEEK_HOLE at end errno=%d", errno);
	errno = 0;
	CHECK(lseek(fd, -1, SEEK_DATA) == -1 && errno == ENXIO, "SEEK_DATA -1 errno=%d", errno);
	errno = 0;
	CHECK(lseek(fd, -1, SEEK_HOLE) == -1 && errno == ENXIO, "SEEK_HOLE -1 errno=%d", errno);
	errno = 0;
	CHECK(fallocate(fd, 0, 1, INT64_MAX) == -1 && errno == EFBIG, "allocate past the largest offset errno=%d", errno);
	errno = 0;
	CHECK(fallocate(fd, FALLOC_FL_KEEP_SIZE, 1, INT64_MAX) == -1 && errno == EFBIG, "keep-size allocate past the largest offset errno=%d", errno);
	errno = 0;
	CHECK(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 1, INT64_MAX) == -1 && errno == EFBIG, "punch past the largest offset errno=%d", errno);
	errno = 0;
	CHECK(fallocate(fd, FALLOC_FL_PUNCH_HOLE, 1, INT64_MAX) == -1 && errno == EOPNOTSUPP, "punch without KEEP_SIZE past the largest offset errno=%d", errno);

	CHECK(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 512 << 10, 4096) == 0, "punch errno=%d", errno);
	char c = 1;
	CHECK(pread(fd, &c, 1, (512 << 10) + 7) == 1 && c == 0, "punched byte %d", c);
	CHECK(pread(fd, &c, 1, (512 << 10) + 4096) == 1 && c == 'D', "byte past the punch %d", c);

	struct stat st;
	fstat(fd, &st);
	CHECK(st.st_size == 1 << 20, "punch changed size %lld", (long long)st.st_size);
	errno = 0;
	CHECK(fallocate(fd, FALLOC_FL_PUNCH_HOLE, 0, 4096) == -1 && errno == EOPNOTSUPP, "punch without KEEP_SIZE errno=%d", errno);
	CHECK(fallocate(fd, FALLOC_FL_KEEP_SIZE, 1 << 20, 4096) == 0, "keep-size allocate errno=%d", errno);
	fstat(fd, &st);
	CHECK(st.st_size == 1 << 20, "keep-size allocate changed size %lld", (long long)st.st_size);
	CHECK(fallocate(fd, 0, 1 << 20, 4096) == 0, "allocate errno=%d", errno);
	fstat(fd, &st);
	CHECK(st.st_size == (1 << 20) + 4096, "allocate size %lld", (long long)st.st_size);
	CHECK(fsync(fd) == 0, "fsync errno=%d", errno);
	CHECK(fdatasync(fd) == 0, "fdatasync errno=%d", errno);
	close(fd);
}

static void append(void) {
	int fd = open("/w/a", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	CHECK(write(fd, "xx", 2) == 2, "write errno=%d", errno);
	CHECK(fcntl(fd, F_SETFL, O_APPEND) == 0, "F_SETFL errno=%d", errno);
	CHECK(fcntl(fd, F_GETFL) & O_APPEND, "O_APPEND not set");
	lseek(fd, 0, SEEK_SET);
	CHECK(write(fd, "y", 1) == 1, "append write errno=%d", errno);
	CHECK(fcntl(fd, F_SETFL, 0) == 0, "F_SETFL errno=%d", errno);
	CHECK(!(fcntl(fd, F_GETFL) & O_APPEND), "O_APPEND not cleared");
	lseek(fd, 0, SEEK_SET);
	CHECK(write(fd, "z", 1) == 1, "write errno=%d", errno);
	close(fd);
	char b[8] = {0};
	fd = open("/w/a", O_RDONLY);
	CHECK(read(fd, b, sizeof b) == 3 && !strcmp(b, "zxy"), "append content %s", b);
	close(fd);
}

static void readonly(void) {
	int fd = open("/ro/f", O_RDONLY);
	CHECK(fd >= 0, "open /ro/f errno=%d", errno);
	errno = 0;
	void *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(m == MAP_FAILED && errno == EACCES, "shared writable map of a read-only file: errno=%d", errno);
	char *r = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0);
	CHECK(r != MAP_FAILED && r[0] == 'x', "shared read map errno=%d", errno);
	if (r != MAP_FAILED) {
		errno = 0;
		CHECK(mprotect(r, 4096, PROT_READ | PROT_WRITE) == -1 && errno == EACCES, "mprotect write errno=%d", errno);
		munmap(r, 4096);
	}
	char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	CHECK(p != MAP_FAILED, "private map errno=%d", errno);
	if (p != MAP_FAILED) {
		p[0] = 'q';
		munmap(p, 4096);
	}
	close(fd);
}

int main(void) {
	shared_map();
	host_writer();
	private_map();
	holes("/w/sparse");
	holes("/m/sparse");
	append();
	readonly();
	if (fails)
		return 1;
	printf("HOSTMAP-OK\n");
	return 0;
}
