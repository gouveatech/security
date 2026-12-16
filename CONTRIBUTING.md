# Contributing

- PHP 8.1 or newer is required.
- Keep runtime dependencies at zero unless a concrete security or maintenance
  need justifies a change.
- Add regression tests for defects and update both README files when public API
  behavior changes.
- Use synthetic data and secrets in tests and examples.
- Run `composer validate --strict`, `composer test`, and `composer analyse`.
- Do not include credentials, real customer data, AI co-authorship, or generated
  vendor files in commits.

The public API is in preview and can change before version 1.0.
