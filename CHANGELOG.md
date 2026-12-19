# Changelog

## [Unreleased]

### Added
- `smm explain <CVE>`: checks whether one CVE or GitHub advisory affects this machine, a server over SSH, a cluster, a repository or an image. It gives a verdict for each with the reason, the fix and, with `--evidence`, what it rests on
- a settings file, `~/.config/smm/config.yaml`, with your systems and Claude login in profiles
- requirements, design, acceptance tests and roadmap, for a local CLI first, then a server with collectors
- how Claude is used, the measurements behind the design, a walkthrough and the configuration
