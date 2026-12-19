# Configuration
- [Configuration](#configuration)
  - [Local CLI](#local-cli)
  - [Settings](#settings)
  - [Server](#server)
  - [What You Can't Change](#what-you-cant-change)

## Local CLI
`~/.config/smm/config.yaml`. `smm config init` asks a few questions and writes it:

```yaml
default_profile: personal

profiles:
  personal:
    claude: { config_dir: ~/.claude }
    systems:
      - { name: homelab, cluster: homelab }     # kubeconfig context
      - { name: monitor, machine: monitor }     # SSH config name
      - { name: mailer, repo: ~/code/mailer }
  work:
    claude: { config_dir: ~/.claude-work }
    systems:
      - { name: shop, image: "registry.example.com/shop:latest" }

defaults:
  fresh_for: { facts: 1d }
```

- **a profile** has its own Claude login, systems, sources and history. A run uses one: `-p work`
- **the order**: flag, environment variable (`SMM_...`), profile, `defaults`, built-in
- `smm config list` shows every setting, its value and where it came from
- a misspelt setting is an error
- **no secrets in the file**: it only says where they are, so it's safe in your dotfiles

## Settings
| Setting | Default | Means |
| --- | --- | --- |
| `fresh_for.sources` | `1h` | how long a download counts as current. Can be set for each source |
| `fresh_for.facts` | `7d` | after this, status says "out of date" |
| `keep.verdicts` | `forever` | with their evidence |
| `keep.runs` | `90d` | what `smm` did and when |
| `keep.facts` | `10` | older copies for each system, to see what changed |
| `keep.advisories` | `30d` | downloaded copies |
| `claude.model` | `sonnet` | |
| `claude.daily_limit` | `500` | calls that `smm check` may make in 24 hours, for each profile. It's there to stop a runaway. `smm explain` doesn't count |
| `claude.parallel` | `8` | calls at once, up to 16 |
| `claude.timeout` | `2m` | for each call |
| `claude.read_source` | `false` | for each repo: lets Claude see code that uses the affected package |
| `find.catch_up` | `2d` | how far back the first check looks. A large setup takes about 10 minutes for two days. `--since` goes further. After that it carries on from the last one, up to 60 days |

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
| `mute.longest` | `90d` | so nothing is silenced for good |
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
