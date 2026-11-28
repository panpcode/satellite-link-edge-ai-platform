output "bucket" {
  value = aws_s3_bucket.objects.bucket
}

output "kms_key_arn" {
  value = aws_kms_key.objects.arn
}

output "ingester_policy_arn" {
  value = aws_iam_policy.ingester.arn
}

output "vision_worker_policy_arn" {
  value = aws_iam_policy.vision_worker.arn
}
