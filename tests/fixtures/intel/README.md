# Intelligence feed fixtures

Recorded **format** fixtures for adapter tests. They reproduce each provider's
response structure exactly (field names, CSV header, RSS/Atom markup, FCA
description layout) but every indicator is a reserved/test value (`.example`,
`.test`, `.invalid`, `example.com`, Ofcom drama numbers). Real third-party feed
records are deliberately NOT committed: several providers forbid redistribution
and this repository is public. Structures were captured from live responses on
2026-12-28 (see docs/INTELLIGENCE_SOURCES.md).
