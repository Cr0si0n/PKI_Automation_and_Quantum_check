resource "aws_acm_certificate" "imported" {
  private_key      = file("certs/shop.key")
  certificate_body = file("certs/shop.crt")
}
resource "aws_acm_certificate" "managed" {
  domain_name       = "api.example.com"
  validation_method = "DNS"
}
resource "aws_lb_listener" "shop_https" {
  load_balancer_arn = aws_lb.shop.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = aws_acm_certificate.imported.arn
  # shop.example.com
}
resource "aws_lb_listener" "api_https" {
  load_balancer_arn = aws_lb.api.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.managed.arn
}
resource "aws_lb_listener" "legacy_https" {
  port            = 443
  protocol        = "HTTPS"
  ssl_policy      = "ELBSecurityPolicy-2016-08"
  certificate_arn = aws_acm_certificate.managed.arn
}
resource "aws_iam_server_certificate" "old" {
  name             = "old-cert"
  certificate_body = file("old.crt")
  private_key      = file("old.key")
}
