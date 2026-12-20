# Contributing

Ideas, bug reports and pull requests are welcome. It's early, so comments on [the design](docs/02-design.md) help most.

## Before you start
- search the [existing issues](https://github.com/adegoodyer/save-my-mornings/issues) first
- for a new command or a change in behaviour, open an issue to agree it before writing code
- for a security problem, follow [SECURITY.md](SECURITY.md) instead of opening an issue

## Guidelines
- [docs/02-design.md](docs/02-design.md) has what's planned and the decisions already made
- if code can do it reliably, code does it; Claude is for judgement
- no evidence means "inconclusive", never "not affected"
- `smm` never changes a system
- diagrams come from [a script](docs/images/src/diagrams.py): change it and run it again, don't edit the SVGs. Each one is drawn for GitHub's light and dark themes
- use made-up names (`acme/shop`, `example.com`) in examples, tests and issues, never real systems

## Pull requests
- one change each, on a branch named `<type>/<description>`, such as `docs/windows-hosts`
- commit subjects: one line saying what it does, such as `Add host scan`
- add a line under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for anything a user would notice
- run `task check` before pushing: see [DEVELOPMENT.md](DEVELOPMENT.md)

## Licence
Contributions are accepted under the [MIT licence](LICENSE).
