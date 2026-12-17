# Server-side guardrails for wasmbox. Applied by Erika from his host (design/erika.md §3).
# The agent's token has no Administration permission, so it can't undo any of this.

import {
  to = github_repository.wasmbox
  id = var.repository
}

resource "github_repository" "wasmbox" {
  name        = var.repository
  description = "Secure, small and fast WebAssembly sandbox on a library OS (Unikraft + WAMR)."
  visibility  = var.visibility

  has_issues   = true
  has_projects = false
  has_wiki     = false

  # Squash-only: the PR title (Conventional Commit, checked by the gate) becomes the commit on main.
  allow_merge_commit          = false
  allow_rebase_merge          = false
  allow_squash_merge          = true
  squash_merge_commit_title   = "PR_TITLE"
  squash_merge_commit_message = "PR_BODY"
  allow_auto_merge            = true
  delete_branch_on_merge      = true

  archive_on_destroy = true

  lifecycle {
    prevent_destroy = true
  }
}

# Dependabot alerts: their own resource since provider 6.13 (the repository's
# `vulnerability_alerts` argument is deprecated, #10). Imported, so the move is a no-op on the
# live repository: the argument was optional and computed, so dropping it changes nothing.
import {
  to = github_repository_vulnerability_alerts.wasmbox
  id = var.repository
}

resource "github_repository_vulnerability_alerts" "wasmbox" {
  repository = github_repository.wasmbox.name
  enabled    = true
}

# No bypass actors: Erika goes through PRs too; his authority is the commit signature.
resource "github_repository_ruleset" "main" {
  count       = var.enable_ruleset ? 1 : 0
  name        = "main"
  repository  = github_repository.wasmbox.name
  target      = "branch"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["~DEFAULT_BRANCH"]
      exclude = []
    }
  }

  rules {
    deletion                = true
    non_fast_forward        = true
    required_linear_history = true

    pull_request {
      required_approving_review_count   = 0
      dismiss_stale_reviews_on_push     = true
      require_code_owner_review         = false
      require_last_push_approval        = false
      required_review_thread_resolution = false
    }

    required_status_checks {
      strict_required_status_checks_policy = true
      required_check {
        context = "check"
      }
      required_check {
        context = "gate"
      }
    }
  }
}

# Supply chain: only GitHub-owned actions (pinned by SHA in the workflows).
resource "github_actions_repository_permissions" "wasmbox" {
  repository      = github_repository.wasmbox.name
  enabled         = true
  allowed_actions = "selected"
  allowed_actions_config {
    github_owned_allowed = true
    verified_allowed     = false
    patterns_allowed     = []
  }
}

# GITHUB_TOKEN in workflows is read-only by default and can't approve PRs.
resource "github_workflow_repository_permissions" "wasmbox" {
  repository                       = github_repository.wasmbox.name
  default_workflow_permissions     = "read"
  can_approve_pull_request_reviews = false
}
