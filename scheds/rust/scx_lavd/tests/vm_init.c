/* SPDX-License-Identifier: GPL-2.0 */
/* Minimal init for the disposable LAVD regression guest. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void mount_fs(const char *type, const char *target)
{
	if (mount(type, target, type, 0, NULL)) {
		perror(target);
		exit(1);
	}
}

int main(void)
{
	struct rlimit limit = { RLIM_INFINITY, RLIM_INFINITY };
	char filter[256] = "soft_affinity";
	FILE *filter_file;
	int status = 0, result = 1;
	pid_t pid;

	setbuf(stdout, NULL);
	mkdir("/proc", 0755);
	mkdir("/sys", 0755);
	mkdir("/dev", 0755);
	mkdir("/run", 0755);
	mkdir("/tmp", 01777);
	mount_fs("proc", "/proc");
	mount_fs("sysfs", "/sys");
	mount_fs("devtmpfs", "/dev");
	mount_fs("cgroup2", "/sys/fs/cgroup");
	mount("tracefs", "/sys/kernel/tracing", "tracefs", 0, NULL);
	setrlimit(RLIMIT_MEMLOCK, &limit);
	setenv("SCX_LAVD_TEST_VM", "1", 1);
	setenv("PATH", "/", 1);
	filter_file = fopen("/test-filter", "r");
	if (filter_file) {
		if (!fgets(filter, sizeof(filter), filter_file))
			exit(1);
		fclose(filter_file);
	}

	pid = fork();
	if (!pid) {
		execl("/lavd-tests", "lavd-tests", filter,
		      "--ignored", "--test-threads=1", "--nocapture", NULL);
		perror("lavd-tests");
		_exit(1);
	}
	if (pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status))
		result = WEXITSTATUS(status);
	printf("SCX_LAVD_VM_RESULT=%d\n", result);
	sync();
	reboot(RB_POWER_OFF);
	return result;
}
