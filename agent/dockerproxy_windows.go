package main

import (
	"context"
	"errors"
)

func dockerProxy(context.Context, string, string) error {
	return errors.New("not available on Windows")
}
