# Configuration
- [Configuration](#configuration)
  - [Local CLI](#local-cli)
  - [Settings](#settings)
    - [Without a Login, GitHub Is Slow](#without-a-login-github-is-slow)
  - [Every Morning](#every-morning)
  - [Server](#server)
  - [What You Can't Change](#what-you-cant-change)

## Local CLI
`smm config init` asks a few questions and writes `~/.config/smm/config.yaml`:

```yaml
default_profile: personal

profiles:
  personal:
    claude: { config_dir: ~/.claude }
    systems:
      - { name: homelab, cluster: homelab }     # kubeconfig context
      - { name: monitor, machine: monitor }     # SSH config name
      - { name: mailer, repo: ~/code/mailer }
    sources:
      - { github: argoproj/argo-cd, for: [argocd] }   # its advisories, also those with no CVE number
  work:
    claude: { config_dir: ~/.claude-work }
    systems:
      - { name: shop, image: "registry.example.com/shop:latest" }

defaults:
  keep: { runs: 30d }
```

- **a profile** has its own Claude login, systems and history. A run uses one: `-p work`
- **the order**: environment variable, profile, `defaults`, built in
- a misspelt setting is an error that suggests the right one
- **no secrets in the file**: it only says where they are, so it's safe in your dotfiles

| Command | Does |
| --- | --- |
| `smm config list` | shows every setting, its value and where it came from |
| `smm config set claude.model opus` | changes one. `--defaults` does it for every profile |
| `smm config unset claude.model` | goes back to the default |
| `smm config add web ssh:web1` | adds a system. With `-p` and a new name it makes that profile |
| `smm config remove web` | stops checking one |
| `smm sources suggest` | finds projects to follow from what you run and asks about each |
| `smm sources add argoproj/argo-cd argocd` | follows one. The rest is what it's called on your systems, such as an image's name |
| `smm sources remove argoproj/argo-cd` | stops following it |
| `smm doctor` | sees that it all works: the settings, the Claude login, each system and the public sources |

- editing by hand is fine too. These commands leave the rest of the file as it was, with its comments
- `smm doctor` costs no Claude calls. `--redact` hides names, hosts and folders for a bug report

## Settings
| Setting | Default | Means |
| --- | --- | --- |
| `claude.config_dir` | - | which Claude login to use, as a folder. Empty for the usual one |
| `claude.model` | `sonnet` | the model that weighs the evidence |
| `claude.parallel` | `8` | Claude calls at once, up to 16 |
| `claude.timeout` | `2m` | for each call |
| `claude.daily_limit` | `500` | calls that `smm check` may make in 24 hours, for each profile. It's there to stop a runaway. `smm explain` doesn't count |
| `find.catch_up` | `2d` | how far back the first check looks. A large setup takes about 10 minutes for two days. `--since` goes further. After that it carries on from the last one, up to 60 days |
| `fresh_for.sources` | `1h` | how long a download counts as current |
| `fresh_for.checks` | `25h` | after this, `smm status` says that it's out of date |
| `mute.longest` | `90d` | the longest that `smm mute` can hide something, so nothing is silenced for good |
| `keep.runs` | `90d` | what each check did and when |
| `keep.downloads` | `30d` | copies of public pages |

- each has a variable for a single run: `SMM_CLAUDE_MODEL` for `claude.model`. `SMM_PROFILE` picks the profile and `SMM_CONFIG` the file
- verdicts are kept for good, with their evidence

### Without a Login, GitHub Is Slow
It answers 60 requests an hour for each address. Every project you follow takes one for each check, so about 40 fit. `smm sources suggest` can need more. With `GITHUB_TOKEN` or `GH_TOKEN` set it's 5,000:

```bash
GITHUB_TOKEN=$(gh auth token) smm sources suggest
```

- it's only sent to `api.github.com` and isn't stored. It needs no permissions

## Every Morning
`~/.config/systemd/user/smm-check.service`:

```ini
[Unit]
Description=Look for new vulnerabilities that affect these systems

[Service]
Type=oneshot
# 1 means that something needs looking at, which isn't a failure
SuccessExitStatus=1
TimeoutStartSec=1h
Environment=PATH=%h/go/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=%h/go/bin/smm check
```

`~/.config/systemd/user/smm-check.timer`:

```ini
[Unit]
Description=Run smm check every morning

[Timer]
OnCalendar=*-*-* 07:00
# after the machine was off, as soon as it's on
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now smm-check.timer
loginctl enable-linger                         # also when you aren't logged in
journalctl --user -u smm-check -o cat -e       # what it said
```

- a timer has a bare environment. Add the folders of `claude`, `kubectl` and `syft` to `PATH` if they're somewhere else, such as mise's `%h/.local/share/mise/shims`
- `KUBECONFIG` isn't set either. Set it if yours isn't `~/.kube/config`
- SSH keys need to work without a passphrase prompt

## Server
Set in the Helm chart's values. The same settings, plus:

| Setting | Default | Means |
| --- | --- | --- |
| `slack.webhookSecret` | - | the Kubernetes Secret with the webhook |
| `claude.loginSecret` | - | the Secret with a token from `claude setup-token`. It lasts a year |
| `alerts.on` | `urgent, soon` | see [urgency](02-design.md#alerts) |
| `alerts.quiet_hours` | `22:00-07:00` | the morning's message comes when they end |
| `alerts.wake_for` | `urgent` | gets through quiet hours |
| `alerts.remind_after` | `never` | asks again about anything unfixed |
| `collectors.silent_after` | `1d` | then it's an alert |
| `heartbeat.url` | - | an outside monitor to ping after each run |

## What You Can't Change
Otherwise you'd have to read the config before trusting a verdict:

- "not affected" needs evidence
- Claude has no access to your systems
- the investigator is never told what you run
- collectors only do the fixed checks
- profiles never mix
- `smm` never changes a system
