output "ruleset_id" {
  description = "ID of the main-branch ruleset (null when disabled)."
  value       = var.enable_ruleset ? github_repository_ruleset.main[0].ruleset_id : null
}
