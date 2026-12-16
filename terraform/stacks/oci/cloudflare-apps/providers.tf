# Auth: CLOUDFLARE_API_TOKEN in the environment. In CI it is the token `infra cloudflare-ci-token`
# creates: DNS, Access apps and policies, and WAF only. No tunnel permission at all.
provider "cloudflare" {}
