//go:build !linux

package cluster

import (
	"errors"
	"io"
)

func Run(_ []string, _, _ io.Writer) error {
	return errors.New("Nixnetes currently supports Linux hosts only")
}
