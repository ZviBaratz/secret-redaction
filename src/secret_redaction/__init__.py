"""Keep credentials out of AI coding agents' transcripts.

Two tools on one rule table: `redact-secrets`, a filter for anything about to
be printed (stream_filter), and `scrub-transcript-secrets`, which removes what
is already on disk (scrub_cli).
"""

__version__ = "0.1.3"
