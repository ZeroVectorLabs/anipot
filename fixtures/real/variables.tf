variable "env" {
  default = "dev"
}
variable "create_db" {
  default = false
}
variable "buckets" {
  default = ["app-logs"]
}
