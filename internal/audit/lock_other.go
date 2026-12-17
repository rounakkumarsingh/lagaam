//go:build !unix

package audit

import (
	"errors"
	"os"
)

func lockFile(*os.File) error {
	return errors.New("the audit log needs file locking, which this platform does not provide")
}
