#!/usr/bin/env bash
# Read-only checks for the three incident response playbooks (DEPI Project 4).
# Usage:
#   ./verify_containment.sh ec2 <instance-id> <role-name>
#   ./verify_containment.sh key <user-name> <access-key-id>
#   ./verify_containment.sh s3  <bucket-name> [object-key]
# Run it with the AWS CLI configured for the lab account and region.
# Not run against the exercises (the lab resources were removed): test it on a new lab first.
set -u
pass=0; fail=0

check() {  # description, actual, expected
  if [ "$2" = "$3" ]; then echo "PASS  $1"; pass=$((pass+1))
  else echo "FAIL  $1 (got: '$2', expected: '$3')"; fail=$((fail+1)); fi
}

case "${1:-}" in
  ec2)
    id=${2:?instance id}; role=${3:?role name}
    sgs=$(aws ec2 describe-instances --instance-ids "$id" \
      --query 'Reservations[].Instances[].SecurityGroups[].GroupName' --output text)
    check "only quarantine-sg is attached" "$sgs" "quarantine-sg"

    prof=$(aws ec2 describe-instances --instance-ids "$id" \
      --query 'Reservations[].Instances[].IamInstanceProfile.Arn' --output text)
    [ "$prof" = "None" ] && prof=""
    check "no instance profile attached" "$prof" ""

    prot=$(aws ec2 describe-instance-attribute --instance-id "$id" \
      --attribute disableApiTermination --query 'DisableApiTermination.Value' --output text)
    check "termination protection is on" "$prot" "True"

    if aws iam get-role-policy --role-name "$role" --policy-name AWSRevokeOlderSessions >/dev/null 2>&1
    then r=found; else r=missing; fi
    check "session revoke policy exists on the role" "$r" "found"

    snap=$(aws ec2 describe-snapshots --owner-ids self \
      --filters Name=tag:Case,Values=IR-EC2-001 --query 'Snapshots[].State' --output text)
    check "evidence snapshot is completed" "$snap" "completed"
    ;;

  key)
    user=${2:?user name}; key=${3:?access key id}
    st=$(aws iam list-access-keys --user-name "$user" \
      --query "AccessKeyMetadata[?AccessKeyId=='$key'].Status" --output text)
    if [ -z "$st" ] || [ "$st" = "Inactive" ]; then st="Inactive or deleted"; fi
    check "leaked key no longer active" "$st" "Inactive or deleted"
    ;;

  s3)
    b=${2:?bucket name}; obj=${3:-}
    bpa=$(aws s3api get-public-access-block --bucket "$b" \
      --query 'PublicAccessBlockConfiguration.[BlockPublicAcls,IgnorePublicAcls,BlockPublicPolicy,RestrictPublicBuckets]' \
      --output text | tr '\t' ' ')
    check "Block Public Access is fully on" "$bpa" "True True True True"

    if aws s3api get-bucket-policy --bucket "$b" >/dev/null 2>&1; then p=present; else p=none; fi
    check "no bucket policy" "$p" "none"

    if [ -n "$obj" ]; then
      code=$(curl -s -o /dev/null -w '%{http_code}' "https://$b.s3.amazonaws.com/$obj")
      check "anonymous read is denied" "$code" "403"
    fi
    ;;

  *)
    echo "Usage: $0 ec2 <instance-id> <role-name> | key <user-name> <access-key-id> | s3 <bucket> [object-key]"
    exit 2
    ;;
esac

echo "Passed: $pass  Failed: $fail"
[ "$fail" -eq 0 ]
