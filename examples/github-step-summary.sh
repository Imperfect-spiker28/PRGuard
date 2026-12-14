#!/usr/bin/env bash
echo '### PRGuard Verification' >> "$GITHUB_STEP_SUMMARY"
pytest -q >> "$GITHUB_STEP_SUMMARY"
