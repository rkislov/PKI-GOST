package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rkislov/PKI-GOST/internal/agent"
	"github.com/rkislov/PKI-GOST/internal/deployment"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || (args[0] != "sync" && args[0] != "check" && args[0] != "retry") {
		return errors.New("cus-gost-agent: команды sync, check и retry --authority <имя>")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("config", "/etc/cus-gost-agent/agent.json", "private configuration")
	dir := flags.String("state-dir", "/var/lib/cus-gost-agent", "private state directory")
	authority := flags.String("authority", "", "optional authority name from configuration")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || (args[0] == "retry" && *authority == "") {
		return errors.New("retry требует --authority; позиционные аргументы не поддерживаются")
	}
	var cfg agent.Config
	if err := deployment.ReadPrivateJSON(*path, &cfg); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	return agent.Run(ctx, cfg, *dir, args[0], *authority, slog.Default())
}
