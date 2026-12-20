package runtime

import (
	"context"
	"errors"
	"strings"
	"time"
)

// ValidationError reports invalid arguments passed to Docker create helpers
// before any subprocess is executed.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}

// ValidateDockerNetwork validates and normalizes a Docker network name and driver.
// An empty driver defaults to "bridge".
func ValidateDockerNetwork(name, driver string) (string, string, error) {
	name = strings.TrimSpace(name)
	if !dockerIDRe.MatchString(name) {
		return "", "", &ValidationError{Message: "invalid docker network name"}
	}
	driver = strings.TrimSpace(driver)
	if driver == "" {
		driver = "bridge"
	}
	switch driver {
	case "bridge", "overlay", "macvlan", "ipvlan":
	default:
		return "", "", &ValidationError{Message: "unsupported network driver"}
	}
	return name, driver, nil
}

// ValidateDockerVolume validates and normalizes a Docker volume name and driver.
// An empty driver defaults to "local".
func ValidateDockerVolume(name, driver string) (string, string, error) {
	name = strings.TrimSpace(name)
	if !dockerIDRe.MatchString(name) {
		return "", "", &ValidationError{Message: "invalid docker volume name"}
	}
	driver = strings.TrimSpace(driver)
	if driver == "" {
		driver = "local"
	}
	if !dockerIDRe.MatchString(driver) {
		return "", "", &ValidationError{Message: "invalid docker volume driver"}
	}
	return name, driver, nil
}

// CreateNetwork validates inputs and creates a Docker network with a bounded timeout.
// On success, ActionResult.Output holds the trimmed network ID returned by Docker.
func (m *Manager) CreateNetwork(ctx context.Context, name, driver string) (ActionResult, error) {
	cleanName, cleanDriver, err := ValidateDockerNetwork(name, driver)
	if err != nil {
		return ActionResult{}, err
	}
	cmdStr := "docker network create --driver " + cleanDriver + " " + cleanName
	if !m.DockerAvailable() {
		return ActionResult{OK: false, DryRun: true, Command: cmdStr, Output: ErrDockerUnavailable.Error()}, ErrDockerUnavailable
	}
	out, _, _, err := runCmdBounded(ctx, 10*time.Second, "", maxExecOutputBytes, "docker", "network", "create", "--driver", cleanDriver, cleanName)
	trimmed := strings.TrimSpace(out)
	if err != nil {
		if trimmed == "" {
			return ActionResult{OK: false, Command: cmdStr}, err
		}
		return ActionResult{OK: false, Command: cmdStr, Output: trimmed}, errors.New(trimmed)
	}
	return ActionResult{OK: true, Command: cmdStr, Output: trimmed}, nil
}

// CreateVolume validates inputs and creates a Docker volume with a bounded timeout.
func (m *Manager) CreateVolume(ctx context.Context, name, driver string) (ActionResult, error) {
	cleanName, cleanDriver, err := ValidateDockerVolume(name, driver)
	if err != nil {
		return ActionResult{}, err
	}
	cmdStr := "docker volume create --driver " + cleanDriver + " " + cleanName
	if !m.DockerAvailable() {
		return ActionResult{OK: false, DryRun: true, Command: cmdStr, Output: ErrDockerUnavailable.Error()}, ErrDockerUnavailable
	}
	out, _, _, err := runCmdBounded(ctx, 10*time.Second, "", maxExecOutputBytes, "docker", "volume", "create", "--driver", cleanDriver, cleanName)
	trimmed := strings.TrimSpace(out)
	if err != nil {
		if trimmed == "" {
			return ActionResult{OK: false, Command: cmdStr}, err
		}
		return ActionResult{OK: false, Command: cmdStr, Output: trimmed}, errors.New(trimmed)
	}
	return ActionResult{OK: true, Command: cmdStr, Output: trimmed}, nil
}
