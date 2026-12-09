resource "google_compute_managed_ssl_certificate" "www" {
  name = "www-cert"
  managed { domains = ["www.example.com"] }
}
resource "google_compute_ssl_certificate" "intranet" {
  name        = "intranet"
  private_key = file("intranet.key")
  certificate = file("intranet.crt")
}
resource "google_compute_ssl_policy" "lb" {
  name            = "lb-policy"
  min_tls_version = "TLS_1_0"
}
