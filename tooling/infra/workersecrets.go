package main

import (
	"errors"
	"fmt"
	"slices"
)

// infra worker-secrets list|set|delete APP [KEY]: a Worker's runtime secrets live only in
// Cloudflare. Names are readable, values never are.

func cmdWorkerSecrets(o opts) error {
	const usage = "usage: infra worker-secrets list APP | set APP KEY | delete APP KEY [-y]"
	if len(o.args) < 2 {
		return errors.New(usage)
	}
	verb, appName, rest := o.args[0], o.args[1], o.args[2:]
	switch {
	case verb == "list" && len(rest) == 0:
	case (verb == "set" || verb == "delete") && len(rest) == 1:
		if !secretKeyPattern.MatchString(rest[0]) {
			return fmt.Errorf("%q is not a valid secret name: use upper-case letters, digits and underscores, not starting with a digit", rest[0])
		}
	default:
		return errors.New(usage)
	}
	if err := laptopOnly(); err != nil {
		return err
	}
	cat, _, err := loadCatalogForConfig()
	if err != nil {
		return err
	}
	a, err := cat.find(appName)
	if err != nil {
		return err
	}
	if a.AssetsOnly {
		return fmt.Errorf("app %s is assets only (%s/%s.yaml): it has no Worker code, so there are no secrets to manage", a.Name, appsDir, a.Name)
	}
	c, err := askToken("worker-secrets "+verb, needs(permWorkersScripts))
	if err != nil {
		return err
	}

	names, err := c.workerSecretNames(a.Worker)
	if err != nil {
		return err
	}
	switch verb {
	case "list":
		fmt.Printf("Worker %s has %d secret(s):\n", a.Worker, len(names))
		for _, n := range names {
			fmt.Println("  " + n)
		}
		return nil
	case "set":
		value, err := promptLine("Value for "+rest[0]+" (input is hidden): ", true)
		if err != nil {
			return fmt.Errorf("read the value: %w", err)
		}
		if value == "" {
			return errors.New("the value is empty; nothing was set")
		}
		if err := c.putWorkerSecret(a.Worker, rest[0], value); err != nil {
			return err
		}
		verbed := "Added"
		if slices.Contains(names, rest[0]) {
			verbed = "Overwrote"
		}
		okf("%s %s on Worker %s.", verbed, rest[0], a.Worker)
		return nil
	}
	if !slices.Contains(names, rest[0]) {
		infof("Worker %s has no secret %s; nothing to delete.", a.Worker, rest[0])
		return nil
	}
	if err := confirm("delete", fmt.Sprintf("Delete secret %s from Worker %s?", rest[0], a.Worker), o.yes); err != nil {
		return err
	}
	if err := c.deleteWorkerSecret(a.Worker, rest[0]); err != nil {
		return fmt.Errorf("delete secret %s: %w", rest[0], err)
	}
	okf("Deleted %s from Worker %s.", rest[0], a.Worker)
	return nil
}
