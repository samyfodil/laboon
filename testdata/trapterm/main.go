// trapterm traps SIGTERM and SIGINT, says it is ready, and on the first one
// exits 3, or with the argument "hold" says so and keeps running.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
	fmt.Println("ready")
	<-c
	if len(os.Args) > 1 && os.Args[1] == "hold" {
		fmt.Println("held")
		select {}
	}
	os.Exit(3)
}
