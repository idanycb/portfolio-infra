//go:build !linux

package main

import "errors"

func exchangeMain([]string) error {
	return errors.New("the Tailscale OAuth vault needs Linux (mlock, prctl, /dev/tty)")
}
