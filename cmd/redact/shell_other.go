//go:build !unix

package main

import (
	"os"
	"syscall"
)

var forwarded = []os.Signal{os.Interrupt}

func ownSession() *syscall.SysProcAttr { return nil }

func exitCode(st *os.ProcessState) int { return st.ExitCode() }

func brokenPipe(error) bool { return false }
