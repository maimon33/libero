package main

import (
	"context"
	"errors"
)

// Checks are not available on Windows yet, so none is offered to the hub.
var checkNames []string

func doCheck(context.Context, string, string) (string, error) {
	return "", errors.New("not available on Windows yet")
}
