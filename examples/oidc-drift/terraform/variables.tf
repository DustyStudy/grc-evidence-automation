variable "region" {
  description = "AWS region for the sandbox stack."
  type        = string
  default     = "us-east-1"
}

variable "use_fips_endpoint" {
  description = "Use FIPS endpoints for AWS API calls."
  type        = bool
  default     = true
}
