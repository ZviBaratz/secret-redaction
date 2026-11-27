# Reporting a problem

## A credential the tools miss

Open an issue with the shape of what was missed, never the value.

- **Never paste a real credential**, not a revoked one either. Describe it: its prefix, its
  length, the characters it is made of, and the text around it (`NAME=value`, a JSON key, a log
  line).
- **Say which tool missed it**, the filter or the scrub, and check the guide's two lists of
  known misses first: [docs/guide.md](docs/guide.md).
- A synthetic example that shows the miss is the most useful thing to attach. Build it from
  repeated characters, as the state tables under `scripts/` do.

## A vulnerability in the tools

Something that makes the scrub lose data, rewrite a file nobody named, or print a matched value
is a vulnerability. Report it privately, through GitHub's "Report a vulnerability" on this
repository's Security tab, and not in a public issue.

## What these tools do not promise

They are not a boundary. The filter redacts what is piped through it, and the scrub removes
what its rules know, from files it is pointed at. A credential that reached a transcript has
already left the machine: rotate it.
