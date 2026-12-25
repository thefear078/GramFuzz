# secrets-scanner

Detects committed credentials, tokens, private keys, and high-entropy secret assignments. All matched evidence is redacted via `tf_crypto::redact_secret` before emission.
