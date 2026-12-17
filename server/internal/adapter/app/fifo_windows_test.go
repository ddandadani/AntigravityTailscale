//go:build windows

package app

import "errors"

var errFIFOUnsupported = errors.New("unix FIFOs unsupported on windows")

func createTestFIFO(_ string) error {
	return errFIFOUnsupported
}
