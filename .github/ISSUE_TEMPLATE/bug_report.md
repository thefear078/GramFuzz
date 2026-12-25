name: Bug Report
description: Report a bug in a defensive analyzer, CLI command, or report exporter.
labels: ["bug"]
body:
  - type: textarea
    id: summary
    attributes:
      label: Summary
      description: Clear description of what happened vs expected behavior.
    validations:
      required: true
  - type: textarea
    id: repro
    attributes:
      label: Minimal Reproduction (Synthetic Fixture Only)
      description: Never include real tokens or credentials.
    validations:
      required: true
