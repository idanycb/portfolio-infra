// Command infra is the operator CLI for this repository: Terraform stacks,
// CI credentials and the cluster. Run it from the repository root:
//
//	go run ./tooling/infra help
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type command struct {
	name, args, help string
	run              func(o opts) error
}

var commands []command

func init() {
	commands = []command{
		{"stacks", "", "List the stacks (name/cloud)", cmdStacks},
		{"auth", "[-p PROFILE] [-r REGION]", "Check or refresh the OCI session, signing in if needed", cmdAuth},
		{"fmt", "STACK", "Format the stack's Terraform files", cmdFmt},
		{"validate", "STACK", "Check formatting and validate the stack (no cloud access)", cmdValidate},
		{"init", "STACK", "Initialise a local stack against its remote state", cmdInit},
		{"plan", "STACK", "Plan the stack (Resource Manager stacks are uploaded first) and save the plan", cmdPlan},
		{"apply", "STACK [-y]", "Apply the saved plan if still current (asks first unless -y)", cmdApply},
		{"output", "STACK", "Show the stack's public outputs", cmdOutput},
		{"tf", "STACK ARGS...", "Run any terraform command on a local stack, e.g. tf network state list", cmdTF},
		{"maintenance-check", "", "Read-only: check every CI-visible stack for drift and the node pool for a newer image; prints only which check found something", cmdMaintenanceCheck},
		{"maintenance-report", "", "Keep one GitHub issue in step with the maintenance-check result (the maintenance workflow only)", cmdMaintenanceReport},
		{"bootstrap", "[-y]", "Validate, plan and apply the bootstrap stack, then set up CI and rotate its credentials", cmdBootstrap},
		{"setup-ci", "[-y]", "Create or verify the GitHub environment and sync the OCI variables", cmdSetupCI},
		{"rotate-secret", "[-y]", "Create or rotate the OCI credentials CI signs in with", cmdRotateSecret},
		{"cloudflare-check", "", "Compare cloudflare/cloudflare.yaml with the live Cloudflare account (read-only; asks for a per-run API token)", cmdCloudflareCheck},
		{"cloudflare-apply", "[-y]", "Create the tunnel and set its ingress from cloudflare/cloudflare.yaml (asks first unless -y; asks for a per-run API token)", cmdCloudflareApply},
		{"cloudflare-token", "[-y]", "Read a dashboard-created tunnel-only Cloudflare API token (hidden prompt or stdin), check it, store it as a new version in OCI Vault (the one token that persists, in Vault)", cmdCloudflareToken},
		{"app-validate", "", "Validate every apps/*.yaml catalog file against cloudflare/cloudflare.yaml (offline, no token)", cmdAppValidate},
		{"app-resolve", "APP", "Print repo, worker, kind, template and path of a catalog app as key=value lines for $GITHUB_OUTPUT (offline; the central workflow's validate job)", cmdAppResolve},
		{"wrangler-check", "APP DIR", "Check DIR/wrangler.jsonc against the app contract: the catalog's Worker name, a main Worker source unless the app is assets_only, no routes or build command, assets in ./out (offline)", cmdWranglerCheck},
		{"app-pack", "APP DIR OUT.tar.gz", "DIR is a checkout of the app's repo. Check wrangler.jsonc in the app's folder, then pack what wrangler deploy needs into one tarball (offline; the central workflow's build job)", cmdAppPack},
		{"github-app-rotate", "--key PEM", "Prove a GitHub App key works, then set it as INFRA_DISPATCH_APP_KEY (and the id as a variable) in every catalog app repo (laptop only)", cmdGitHubAppRotate},
		{"app-add", "APP", "Onboard a catalog app on Cloudflare: Worker, custom domains, redirects, the api_hostname CNAME to the tunnel, a rotated deploy token in the deploy-APP GitHub environment, then Worker secrets unless the app is assets_only (asks for a per-run API token)", cmdAppAdd},
		{"worker-secrets", "list|set|delete APP [KEY] [-y]", "List a Worker's secret names, set one (value at a hidden prompt) or delete one (asks for a per-run API token)", cmdWorkerSecrets},
		{"functions-push", "", "Build the two function images for arm64 and push them to OCIR; prints the digest references for the tunnel-token stack", cmdFunctionsPush},
		{"tunnel-rotate", "[-y]", "Rotate the tunnel token in OCI Vault now and wait for the outcome", cmdTunnelRotate},
		{"database-rotate", "[-y]", "Give FinDoc's database user a new password, in the database and in Infisical; the first run creates the user", cmdDatabaseRotate},
		{"tunnel", "", "Open a Bastion port forward to the private Kubernetes API and keep it up until Ctrl-C", cmdTunnel},
		{"cluster-bootstrap", "[-y]", "Through the Bastion tunnel: find ESO's Infisical machine identity (confirms it unless -y), trust the cluster keys in Infisical, install Argo CD, apply the Argo CD projects and the root app", cmdClusterBootstrap},
		{"cluster-projects", "", "Through the Bastion tunnel: apply kubernetes/projects and the root app (Argo CD never syncs the projects itself)", cmdClusterProjects},
		{"cluster-keys", "[-y]", "Make ESO's Infisical identity and both tunnel token gateway deployments trust the cluster's current service-account signing keys", cmdClusterKeys},
		{"infisical-jwt-check", "", "Prove ESO's keyless Infisical login end to end: keys, token claims, login, refusals", cmdInfisicalJWTCheck},
		{"nodes", "", "Show the Kubernetes version and node image the cluster runs, wants and still has to do (through the Bastion tunnel)", cmdNodes},
		{"nodes-update", "[-y]", "Bring the cluster to the oke stack's Kubernetes version and the newest node image: control plane, node pool, then one node at a time, keeping the A1 instances", cmdNodesUpdate},
		{"capacity", "", "Ask OCI whether it could launch a worker node now, per availability domain (needs the DEFAULT profile)", cmdCapacity},
		{"smoke", "", "Milestone 1 checks against the live cluster, tunnel and exposure test (asks for a per-run Cloudflare API token; needs a cluster-bootstrap that bound the identity)", cmdSmoke},
		{"k8s-validate", "", "Render kubernetes/ offline, then kubeconform, yamllint and policy checks (no cluster)", cmdK8sValidate},
		{"cleanup", "[SECTION...] [--execute]", "One-time: find what applying from CI left behind, drift and resources outside Terraform; --execute removes the leftovers, asking first (sections: bucket github files git drift orphans)", cmdCleanup},
	}
}

func main() {
	exit(dispatch(os.Args[1:]))
}

func exit(err error) {
	var code exitCode
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		os.Exit(0)
	case errors.As(err, &code):
		os.Exit(int(code))
	case errors.As(err, &exitErr) && exitErr.ExitCode() > 0:
		errorf("%v", err)
		os.Exit(exitErr.ExitCode())
	default:
		errorf("%v", err)
		os.Exit(1)
	}
}

// exitCode ends the process with a status and no further message.
type exitCode int

func (c exitCode) Error() string { return fmt.Sprintf("exit status %d", int(c)) }

func dispatch(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage()
		return nil
	}
	for _, c := range commands {
		if c.name == args[0] {
			o, err := parseOpts(c.name, args[1:])
			if err != nil {
				return err
			}
			return c.run(o)
		}
	}
	usage()
	return fmt.Errorf("unknown command %q", args[0])
}

func usage() {
	fmt.Fprint(os.Stderr, "Usage: go run ./tooling/infra <command> [flags]\n\n")
	for _, c := range commands {
		fmt.Fprintf(os.Stderr, "  %s%-20s%s %-26s %s\n", cCyan, c.name, cReset, c.args, c.help)
	}
	fmt.Fprint(os.Stderr, "\nFlags, anywhere after the command:\n"+
		"  -c CLOUD    cloud of the stack (default oci)\n"+
		"  -p PROFILE  OCI profile (default TERRAFORM; DEFAULT for Resource Manager stacks)\n"+
		"  -r REGION   OCI region (default: the profile's region)\n"+
		"  -y          approve without asking\n"+
		"  --key FILE  private key file (github-app-rotate)\n"+
		"  --execute   delete what cleanup found, asking first (cleanup)\n")
}

// opts holds the flags every command shares and its positional arguments.
type opts struct {
	cloud, profile, region string
	execute                bool // cleanup
	yes                    bool
	key                    string // github-app-rotate
	maintenance            bool   // set by maintenance-check, the only command that may open a stack in CI
	args                   []string
}

// parseOpts accepts flags before and after positional arguments. For tf,
// everything after the stack name goes to terraform untouched.
func parseOpts(name string, args []string) (opts, error) {
	o := opts{cloud: "oci"}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.StringVar(&o.cloud, "c", o.cloud, "cloud")
	fs.StringVar(&o.profile, "p", "", "OCI profile")
	fs.StringVar(&o.region, "r", "", "OCI region")
	fs.BoolVar(&o.yes, "y", false, "approve without asking")
	fs.StringVar(&o.key, "key", "", "private key file")
	fs.BoolVar(&o.execute, "execute", false, "delete what cleanup found")
	fs.Usage = usage
	for {
		if err := fs.Parse(args); err != nil {
			return o, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return o, nil
		}
		o.args = append(o.args, args[0])
		args = args[1:]
		if name == "tf" {
			o.args = append(o.args, args...)
			return o, nil
		}
	}
}

// stackArg resolves the single STACK argument.
func (o opts) stack() (Stack, error) {
	if len(o.args) == 0 {
		return Stack{}, fmt.Errorf("name a stack. Available: %s", strings.Join(stackKeys(), " "))
	}
	return findStack(o.cloud, o.args[0])
}

func (o opts) onlyStack() (Stack, error) {
	if len(o.args) > 1 {
		return Stack{}, fmt.Errorf("unexpected arguments: %s", strings.Join(o.args[1:], " "))
	}
	return o.stack()
}

func noArgs(o opts) error {
	if len(o.args) > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(o.args, " "))
	}
	return nil
}

func inCI() bool { return os.Getenv("CI") == "true" }
