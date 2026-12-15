SHELL       := bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help
MAKEFLAGS   += --no-builtin-rules --no-print-directory

c ?= oci
s ?= bootstrap
p ?=
r ?=
y ?= 0
a ?=

CLOUD        ?= $(c)
STACK        ?= $(s)
REGION       ?= $(r)
AUTO_APPROVE ?= $(y)
ARGS         ?= $(a)

TF_ROOT   := terraform
SCRIPTS   := scripts/terraform
STACK_DIR := $(if $(filter bootstrap,$(STACK)),$(TF_ROOT)/bootstrap/$(CLOUD),$(TF_ROOT)/stacks/$(CLOUD)/$(STACK))

ORM_TF_VERSION ?= 1.5.x
ORM_STACK_NAME := portfolio-$(STACK)-$(CLOUD)

STATE_BUCKET ?= tf-state
STATE_KEY    := $(STACK)/$(CLOUD)/terraform.tfstate
RUNS_BUCKET  ?= ci-runs

ORM_STACKS := bootstrap/oci
RUNNER     := $(if $(filter $(STACK)/$(CLOUD),$(ORM_STACKS)),orm,local)

PROFILE  ?= $(or $(p),$(if $(filter orm,$(RUNNER)),DEFAULT,TERRAFORM))
OCI_AUTH ?= $(if $(filter orm,$(RUNNER)),api_key,security_token)

path_words       = $(subst /, ,$(1))
AVAILABLE_STACKS := $(sort $(patsubst $(TF_ROOT)/bootstrap/%/,bootstrap/%,$(dir $(wildcard $(TF_ROOT)/bootstrap/*/*.tf)))) \
                    $(sort $(foreach d,$(dir $(wildcard $(TF_ROOT)/stacks/*/*/*.tf)),$(word 4,$(call path_words,$(d)))/$(word 3,$(call path_words,$(d)))))
APPROVE          := false
ifeq ($(words $(AUTO_APPROVE)),1)
  ifneq ($(filter 1 true yes,$(AUTO_APPROVE)),)
    APPROVE := true
  endif
endif

ifneq ($(filter bootstrap apply setup-ci rotate-secret,$(MAKECMDGOALS)),)
  ifneq ($(words $(AUTO_APPROVE)),1)
    $(error AUTO_APPROVE must be one of 0, 1, false, true, no, or yes)
  endif
  ifeq ($(filter 0 1 false true no yes,$(AUTO_APPROVE)),)
    $(error AUTO_APPROVE must be one of 0, 1, false, true, no, or yes)
  endif
endif

STACK_TARGETS := bootstrap fmt validate init plan apply output tf setup-ci rotate-secret

ifneq ($(filter $(STACK_TARGETS),$(MAKECMDGOALS)),)
  ifeq ($(wildcard $(STACK_DIR)/*.tf),)
    $(error No stack at $(STACK_DIR). Available (stack/cloud): $(or $(AVAILABLE_STACKS),none))
  endif
endif

ifneq ($(filter init tf,$(MAKECMDGOALS)),)
  ifneq ($(RUNNER),local)
    $(error '$(filter init tf,$(MAKECMDGOALS))' only works for local stacks; $(STACK)/$(CLOUD) runs in Resource Manager)
  endif
endif

ifneq ($(filter bootstrap setup-ci rotate-secret,$(MAKECMDGOALS)),)
  ifneq ($(RUNNER),orm)
    $(error 'bootstrap', 'setup-ci' and 'rotate-secret' only work for Resource Manager stacks)
  endif
endif

shell_quote = '$(subst ','"'"',$(1))'

export CLOUD STACK_DIR STATE_BUCKET STATE_KEY RUNS_BUCKET
export ORM_STACK_NAME ORM_TF_VERSION PROFILE REGION APPROVE
# OCI_AUTH is also read by Terraform, which rejects the CLI spelling (api_key).
unexport OCI_AUTH
export OCI_CLI_AUTH := $(OCI_AUTH)

.PHONY: help stacks bootstrap fmt validate init plan apply output tf setup-ci rotate-secret _auth cluster-bootstrap smoke k8s-validate

help: ## Show this help
	@printf 'Usage: make <target> [c=CLOUD] [s=STACK] [p=PROFILE] [r=REGION] [y=1] [a=ARGS]\n\n'
	@awk 'BEGIN { FS = ":.*## " } /^[a-z][a-z0-9-]*:.*## / { printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2 }' $(call shell_quote,$(firstword $(MAKEFILE_LIST)))
	@printf '\nCurrent: s=%s c=%s p=%s runner=%s auth=%s\n' $(call shell_quote,$(STACK)) $(call shell_quote,$(CLOUD)) $(call shell_quote,$(PROFILE)) $(call shell_quote,$(RUNNER)) $(call shell_quote,$(OCI_AUTH))

stacks: ## List available stacks (s/c)
	@printf '%s\n' $(foreach stack,$(or $(AVAILABLE_STACKS),(none)),$(call shell_quote,$(stack)))

bootstrap: rotate-secret ## Validate, plan and apply the bootstrap stack, then configure CI and rotate credentials

# Order the existing targets even under make -j, without changing standalone commands.
ifneq ($(filter bootstrap,$(MAKECMDGOALS)),)
  ifneq ($(STACK),bootstrap)
    $(error 'bootstrap' requires s=bootstrap)
  endif
  plan: validate
  apply: plan
  setup-ci: apply
  rotate-secret: setup-ci
endif

fmt: ## Format the stack's Terraform files
	terraform -chdir=$(call shell_quote,$(STACK_DIR)) fmt -recursive

validate: ## Check formatting and validate the stack (no cloud access)
	terraform -chdir=$(call shell_quote,$(STACK_DIR)) fmt -check -recursive
	terraform -chdir=$(call shell_quote,$(STACK_DIR)) init -backend=false -input=false >/dev/null
	terraform -chdir=$(call shell_quote,$(STACK_DIR)) validate

_auth:
	@bash $(call shell_quote,$(SCRIPTS)/auth.sh)

init: _auth ## Initialise a local stack against its remote state
	@bash $(SCRIPTS)/$(RUNNER).sh init

plan: _auth ## Plan the stack (ORM stacks are uploaded first) and save the plan
	@bash $(SCRIPTS)/$(RUNNER).sh plan

apply: _auth $(filter plan,$(MAKECMDGOALS)) ## Apply the saved plan if still current (asks first unless y=1)
	@bash $(SCRIPTS)/$(RUNNER).sh apply

output: _auth ## Show the stack's outputs
	@bash $(SCRIPTS)/$(RUNNER).sh output

tf: _auth ## Run any terraform command on a local stack, e.g. a='state list'
	@bash $(SCRIPTS)/$(RUNNER).sh tf $(ARGS)

setup-ci: _auth ## Create or verify the GitHub environment and sync OCI variables (y=1 skips confirmation)
	@bash $(SCRIPTS)/rotate-secret.sh $@

rotate-secret: _auth $(filter setup-ci,$(MAKECMDGOALS)) ## Create or rotate OCI credentials after setup-ci (y=1 skips confirmation)
	@bash $(SCRIPTS)/rotate-secret.sh $@

# The cluster targets always use the local Terraform stacks (profile p, default TERRAFORM), whatever s/c say.
CLUSTER_PROFILE := $(or $(p),TERRAFORM)
CLUSTER_SCRIPTS := scripts/cluster
export CLUSTER_PROFILE

cluster-bootstrap: ## Over Tailscale: install Argo CD, seed secret zero, apply the root app (needs INFISICAL_IDENTITY_ID)
	@bash $(CLUSTER_SCRIPTS)/bootstrap.sh

smoke: ## Milestone 1 checks against the live cluster, tunnel and exposure test (needs CLOUDFLARE_API_TOKEN)
	@bash $(CLUSTER_SCRIPTS)/smoke.sh

k8s-validate: ## Render kubernetes/ offline, then kubeconform, yamllint and policy checks (no cluster)
	@bash $(CLUSTER_SCRIPTS)/validate.sh
