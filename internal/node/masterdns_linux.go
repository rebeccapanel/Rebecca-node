//go:build linux

package node

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

type masterDNSRunner struct {
	stop chan struct{}
	done chan struct{}
}

func (r *masterDNSRunner) shutdown() {
	close(r.stop)
	<-r.done
}

func startDNSProcess(label, binary, dir, logPath string, env []string, args ...string) (*masterDNSRunner, error) {
	launch := func() (*exec.Cmd, chan error, error) {
		flags := os.O_CREATE | os.O_APPEND | os.O_WRONLY
		if info, err := os.Stat(logPath); err == nil && info.Size() > 10<<20 {
			flags = os.O_CREATE | os.O_TRUNC | os.O_WRONLY
		}
		logFile, err := os.OpenFile(logPath, flags, 0o600)
		if err != nil {
			return nil, nil, err
		}
		command := exec.Command(binary, args...)
		command.Dir = dir
		if len(env) > 0 {
			command.Env = append(os.Environ(), env...)
		}
		command.Stdout, command.Stderr = logFile, logFile
		command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
		if err := command.Start(); err != nil {
			_ = logFile.Close()
			return nil, nil, fmt.Errorf("start %s: %w", label, err)
		}
		exited := make(chan error, 1)
		go func() {
			err := command.Wait()
			_ = logFile.Close()
			exited <- err
		}()
		return command, exited, nil
	}
	command, exited, err := launch()
	if err != nil {
		return nil, err
	}
	select {
	case err := <-exited:
		return nil, fmt.Errorf("%s stopped right after start, see %s: %v", label, logPath, err)
	case <-time.After(time.Second):
	}
	runner := &masterDNSRunner{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(runner.done)
		for {
			select {
			case <-runner.stop:
				_ = command.Process.Kill()
				<-exited
				return
			case <-exited:
			}
			for {
				select {
				case <-runner.stop:
					return
				case <-time.After(5 * time.Second):
				}
				if command, exited, err = launch(); err == nil {
					break
				}
			}
		}
	}()
	return runner, nil
}
