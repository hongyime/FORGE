//go:build !linux

package cli

import "fmt"

func verifyReadOnlyMount(string) error {
	return fmt.Errorf("credential mount verification requires Linux")
}
