variable "owner" {
  description = "GitHub account owning the repository."
  type        = string
  default     = "erik-adelbert"
}

variable "repository" {
  description = "Repository name."
  type        = string
  default     = "wasmbox"
}

variable "visibility" {
  description = "public (decision 0b-B, 2026-12-15) or private (needs GitHub Pro for the ruleset)."
  type        = string
  default     = "public"
  validation {
    condition     = contains(["private", "public"], var.visibility)
    error_message = "visibility must be private or public."
  }
}

variable "enable_ruleset" {
  description = "Create the main-branch ruleset. GitHub Free refuses it on private repos."
  type        = bool
  default     = true
}
