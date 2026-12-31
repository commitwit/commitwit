# Security policy

Please report vulnerabilities privately to **security@commitwit.com**. Do not open a public issue.

Include the affected version or commit, steps to reproduce, and impact. We aim to acknowledge reports within 3 working days.

Scope includes the `commitwit` CLI, receipt signing and verification, the PR card (including secret redaction), and the GitHub Action.

Note: receipts prove integrity, not identity. The signing public key travels inside the receipt, so a receipt re-signed with a different key is not detected unless the verifier pins the key with `--pubkey`. This is a known limitation, not a vulnerability.
