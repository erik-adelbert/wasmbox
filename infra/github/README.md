# infra/github

Repository settings and the `main` ruleset as code. **Applied by Erika from his host**, never
from the sandbox (the sandbox token deliberately lacks the Administration permission).

```bash
export GITHUB_TOKEN="$(gh auth token)"   # admin on the repo
terraform init
terraform plan          # review: import of the repo + ruleset + actions permissions
terraform apply
```

- Applying flips the repo to **public** (decision §0b-B). Rulesets are free on public repos.
- State stays local (`terraform.tfstate`, gitignored). It holds no secrets beyond repo settings.
