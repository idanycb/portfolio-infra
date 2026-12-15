package main

import (
	"errors"
	"fmt"
	"os/exec"
)

func cmdArgv(argv []string) *exec.Cmd { return exec.Command(argv[0], argv[1:]...) }
func runArgv(argv []string) error     { return runAttached(cmdArgv(argv)) }

// withTailscale gives the management stack's Terraform a one-hour Tailscale
// access token and, for a plan, a fresh single-use auth key for the router.
func (l *localStack) withTailscale(mintKey bool) error {
	if l.s.Key() != "management/oci" {
		return nil
	}
	extra, err := tailscaleEnv(mintKey)
	if err != nil {
		return err
	}
	l.env = append(withoutTailscaleCreds(l.env), extra...)
	return nil
}

func cmdInit(o opts) error {
	s, err := o.onlyStack()
	if err != nil {
		return err
	}
	l, err := openLocal(o, s)
	if err != nil {
		return err
	}
	if err := l.init(); err != nil {
		return err
	}
	okf("Initialised.")
	return nil
}

func cmdPlan(o opts) error {
	s, err := o.onlyStack()
	if err != nil {
		return err
	}
	if s.InORM() {
		m, err := openORM(o, s)
		if err != nil {
			return err
		}
		return m.plan()
	}
	l, err := openLocal(o, s)
	if err != nil {
		return err
	}
	if err := l.withTailscale(true); err != nil {
		return err
	}
	return l.plan()
}

func cmdApply(o opts) error {
	s, err := o.onlyStack()
	if err != nil {
		return err
	}
	if s.InORM() {
		m, err := openORM(o, s)
		if err != nil {
			return err
		}
		return m.apply(o.yes)
	}
	l, err := openLocal(o, s)
	if err != nil {
		return err
	}
	if err := l.withTailscale(false); err != nil {
		return err
	}
	return l.apply(o.yes)
}

// stackOutputs returns every output of an applied stack, sensitive ones included.
func stackOutputs(o opts, name string) (map[string]tfOutput, error) {
	s, err := findStack(o.cloud, name)
	if err != nil {
		return nil, err
	}
	if s.InORM() {
		m, err := openORM(o, s)
		if err != nil {
			return nil, err
		}
		return m.outputs()
	}
	l, err := openLocal(o, s)
	if err != nil {
		return nil, err
	}
	return l.outputs()
}

func cmdOutput(o opts) error {
	s, err := o.onlyStack()
	if err != nil {
		return err
	}
	all, err := stackOutputs(o, s.Name)
	if err != nil {
		return err
	}
	return printJSON(publicOutputs(all))
}

func cmdTF(o opts) error {
	s, err := o.stack()
	if err != nil {
		return err
	}
	if len(o.args) < 2 {
		return fmt.Errorf("nothing to run. Example: infra tf %s state list", s.Name)
	}
	l, err := openLocal(o, s)
	if err != nil {
		return err
	}
	if err := l.init(); err != nil {
		return err
	}
	return runAttached(l.tf(o.args[1:]...))
}

// cmdBootstrap runs the whole first-time sequence for the Resource Manager stack.
func cmdBootstrap(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	s, err := findStack(o.cloud, "bootstrap")
	if err != nil {
		return err
	}
	if !s.InORM() {
		return errors.New("bootstrap only works for Resource Manager stacks")
	}
	o.args = []string{"bootstrap"}
	for _, step := range []func(opts) error{cmdValidate, cmdPlan, cmdApply} {
		if err := step(o); err != nil {
			return err
		}
	}
	o.args = nil
	if err := cmdSetupCI(o); err != nil {
		return err
	}
	return cmdRotateSecret(o)
}
