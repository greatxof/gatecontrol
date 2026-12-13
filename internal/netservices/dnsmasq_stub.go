//go:build !linux

package netservices

import "os/exec"

func terminateProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func signalReload(_ *exec.Cmd) error {
	return nil
}

func isProcessAlive(cmd *exec.Cmd) bool {
	return cmd != nil && cmd.Process != nil
}
