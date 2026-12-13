//go:build !linux

package vpn

import "os/exec"

func terminateProcess(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func isProcessAlive(cmd *exec.Cmd) bool {
	return cmd != nil && cmd.Process != nil
}
