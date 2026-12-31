package main

import (
	_ "embed"
	"log"
	"os"
	"os/exec"
)

//go:embed gre_tls.py
var greTLSHelper string

func greTLSCommand(args []string) {
	cmd := exec.Command("python3", append([]string{"-I", "-c", greTLSHelper}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		log.Fatal(err)
	}
}
