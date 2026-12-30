# bounthunt

[Русский](README.md) · **English**

bounthunt keeps a history of authorized bug bounty reconnaissance runs so researchers can review changes over time. The Python CLI coordinates external tools and stores their results in SQLite.

**Published release:** [v1.1.0](https://github.com/bess1lie/bounthunt/releases/tag/v1.1.0) · Python 3.11+ · [MIT](LICENSE)

## What you can review

- A timestamped history of observations.
- Changes in hosts, endpoints and other observations between recorded runs.
- HTML and Markdown reports that include changes where available.

See the [terminal screenshot](screenshots/terminal.png) for the CLI presentation.

## Installation

The published package is [bounthunt on PyPI](https://pypi.org/project/bounthunt/). The project also provides Docker packaging and depends on external utilities for collection.

```sh
pipx install bounthunt
```

## Authorization and limits

Work only within the scope explicitly permitted by the system owner or program. Review the scope policy and the program's automation rules before use. Scope checks enforce the supplied policy. The operator is responsible for obtaining permission and keeping that policy current. Changes between runs reflect available observations and require independent review before reporting a vulnerability.

[CI workflow](.github/workflows/ci.yml) · [Security policy](SECURITY.md)
