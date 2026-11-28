variable "region" {
  type    = string
  default = "eu-central-1"
}

variable "environment" {
  type    = string
  default = "dev"
}

variable "bucket_name" {
  description = "Globally unique name for the image bucket."
  type        = string
}

variable "cold_after_days" {
  description = "Move images to Glacier Instant Retrieval after this many days."
  type        = number
  default     = 90
}

variable "expire_after_days" {
  description = "Delete images after this many days. 0 keeps them forever."
  type        = number
  default     = 0
}
