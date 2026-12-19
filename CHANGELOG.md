# Changelog

## [Unreleased]

### Added
- `smm check`: finds what came out since last time and gives a verdict on whatever you run. `smm status` shows what still needs you and `smm history` how each one went. They print JSON, Markdown and SARIF too
- `smm explain <CVE>`: checks whether one CVE or GitHub advisory affects this machine, a server over SSH, a cluster, a repository or an image. It gives a verdict for each with the reason, the fix and, with `--evidence`, what it rests on
- a settings file, `~/.config/smm/config.yaml`, with your systems and Claude login in profiles
- requirements, design, acceptance tests and roadmap, for a local CLI first, then a server with collectors
- how Claude is used, the measurements behind the design, a walkthrough and the configuration
