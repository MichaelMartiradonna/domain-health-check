#!/usr/bin/env python3
"""Convenience CLI wrapper for running domain-health-check directly."""

import sys

from domain_health.cli import main

if __name__ == "__main__":
    sys.exit(main())
