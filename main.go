package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	switch os.Args[1] {
	case "run":
		run()
	case "child":
		child()
	default:
		panic("bad command")
	}
}
func run() {
	fmt.Println("Running the command", os.Args[2:], "PID=", os.Getpid())
	process_info := append([]string{"child"}, os.Args[2:]...)
	cmd := exec.Command("/proc/self/exe", process_info...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUTS | syscall.CLONE_NEWPID | syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS |
			syscall.CLONE_NEWIPC | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{
			{
				ContainerID: 0,
				HostID:      1000,
				Size:        1,
			},
		},
		GidMappings: []syscall.SysProcIDMap{
			{
				ContainerID: 0,
				HostID:      1000,
				Size:        1,
			},
		},
	}

	must(cmd.Run())
}
func child() {
	fmt.Println("Running Child Process", os.Args[2], "PID=", os.Getpid())

	syscall.Sethostname([]byte("container"))
	path, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	path = path + "/root_for_container"
	must(syscall.Chroot(path))
	must(syscall.Chdir("/"))
	must(syscall.Mount("proc", "proc", "proc", 0, ""))

	os.Clearenv()
	os.Setenv("PATH", "/bin:/usr/bin:/sbin:/usr/sbin")

	cmd := exec.Command(os.Args[2], os.Args[3:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	must(cmd.Run())
	must(syscall.Unmount("proc", 0))
}
