package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rebeccapanel/rebecca-node/internal/certutil"
	appconfig "github.com/rebeccapanel/rebecca-node/internal/config"
	"github.com/rebeccapanel/rebecca-node/internal/node"
)

func main() {
	settings := appconfig.Load()
	if len(os.Args) == 2 {
		var command func(string) ([]byte, error)
		switch os.Args[1] {
		case "--control-certificate":
			command = node.ControlTransportCertificate
		case "--rotate-control-certificate":
			command = node.RotateControlTransportCertificate
		}
		if command != nil {
			public, err := command(settings.RebeccaDataDir)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Print(string(public))
			return
		}
	}

	if err := certutil.EnsureServerCertificate(settings.SSLCertFile, settings.SSLKeyFile); err != nil {
		log.Fatalf("failed to prepare TLS certificate: %v", err)
	}

	server, err := node.New(settings)
	if err != nil {
		log.Fatalf("failed to initialize node service: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if settings.ControlReverseOnly {
		log.Print("Node gRPC runs through the reverse control tunnel")
	} else {
		log.Printf("Node gRPC service listening on %s:%d", settings.ServiceHost, settings.ServicePort)
	}
	if err := server.ServeControl(ctx); err != nil {
		log.Fatal(err)
	}
}
