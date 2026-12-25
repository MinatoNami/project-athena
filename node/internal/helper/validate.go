package helper

import (
	"errors"
	"fmt"
	"os"
)

// ValidateInstall checks what an installer is about to put in place. It writes
// nothing. The node state may not exist yet when the host is not enrolled.
func ValidateInstall(configPath, grantKeyPath, nodeState string) error {
	if _, err := os.Stat(configPath); err != nil {
		return err
	}
	if _, err := LoadConfig(configPath); err != nil {
		return err
	}
	grantKey, err := LoadGrantKey(grantKeyPath)
	if err != nil {
		return err
	}
	identity, taskKey, err := LoadNodeIdentity(nodeState)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := CheckDistinctKeys(grantKey, taskKey); err != nil {
		return err
	}
	if _, err := ManagementHost(identity.CoreURL); err != nil {
		return fmt.Errorf("node state %s: %w", nodeState, err)
	}
	return nil
}
