# Configuration
- [Configuration](#configuration)
  - [Setting Up smm](#setting-up-smm)
  - [The Settings File](#the-settings-file)
    - [Systems](#systems)
    - [Profiles](#profiles)
    - [GitHub Projects](#github-projects)
  - [Changing the Configuration](#changing-the-configuration)
  - [Settings](#settings)
    - [Raising GitHub's Request Limit](#raising-githubs-request-limit)
  - [Running a Check Every Morning](#running-a-check-every-morning)
  - [Server Settings](#server-settings)
  - [What You Can't Change](#what-you-cant-change)

`smm` checks whether newly published software vulnerabilities affect the systems you look after. This page explains how to tell it which systems to check, what each setting does and how to run a check automatically every morning. It assumes you've already [installed `smm`](../README.md#installation).

## Setting Up smm
The quickest way to start is to let `smm` ask you what it needs to know:

```bash
smm config init
```

It asks whether to check the machine you're using, then goes through any Kubernetes clusters that `kubectl` is set up for and lets you add anything else you look after. It also asks which Claude login to use, because `smm` relies on Claude, Anthropic's AI model, to weigh up the evidence about each vulnerability. Nothing is saved until you confirm at the end.

Next, make sure that everything works:

```bash
smm doctor
```

This makes sure that you're logged in to Claude and that `smm` can reach your systems and the public websites it gets its information from. If something is wrong, it says how to fix it. It doesn't look for vulnerabilities or use any of your Claude allowance and it doesn't download container images, so those are first tried during a check.

When it ends with "All is well" you can run your first check with `smm check`. It may also say that it works but there are things to know about, such as not having run a check yet, which doesn't stop you from continuing.

## The Settings File
Your answers are saved in a settings file, which you can also edit by hand. On Linux it's `~/.config/smm/config.yaml` and on macOS it's `~/Library/Application Support/smm/config.yaml`. If you're not sure which file is being used, `smm config list` shows its location on the first line.

This example belongs to someone who looks after a few systems at home and one at work. It uses every section the file can have, so yours will probably be shorter:

```yaml
default_profile: personal

profiles:
  personal:
    claude: { config_dir: ~/.claude }
    systems:
      - { name: homelab, cluster: homelab }     # a Kubernetes cluster
      - { name: monitor, machine: monitor }     # a server, reached over SSH
      - { name: mailer, repo: ~/code/mailer }   # a folder with a program's source code
    sources:
      - { github: argoproj/argo-cd, for: [argocd] }   # a GitHub project to follow and its name on your systems
  work:
    claude: { config_dir: ~/.claude-work }
    systems:
      - { name: shop, image: "registry.example.com/shop:latest" }   # a container image

defaults:
  keep: { runs: 30d }
```

The file doesn't contain any passwords or keys. It only says which of your existing logins to use, so you can keep it with your other configuration files if you store those in Git. It does list what you look after though, so think twice before making it public.

### Systems
A system is anything you want `smm` to check. Each one has a name of your choice and one other entry saying what kind of system it is:

| Entry | What it's for | What to put there |
| --- | --- | --- |
| `machine` | a Linux server or the machine you're using | the server's name in your SSH configuration or `local` for the machine you're using |
| `cluster` | a Kubernetes cluster | the name of its context, which you can find with `kubectl config get-contexts` |
| `repo` | the source code of a program | the folder it's in |
| `image` | a container image | its full name and tag |

Some of these need another tool:

- **Repositories and images** need [Syft](https://github.com/anchore/syft) on your machine. It's a tool that lists the software inside them.
- **Clusters** need `kubectl` on your machine and [Trivy Operator](https://aquasecurity.github.io/trivy-operator) in the cluster. Trivy Operator lists the software in each container, which `smm` can't see from outside. Without it `smm` can check the nodes but reports the containers as not checked.

### Profiles
A profile is a separate group of systems with its own history and, if you want, its own Claude login. Most people only need one. A second is useful when some systems have to be kept apart, such as when your employer's systems have to use your employer's Claude account.

Each command uses a single profile. You can choose it by adding `-p` to the command, such as `smm check -p work`. You can also set `default_profile` to the one you use most so that you don't have to type it. If you have several profiles and don't do either, `smm` asks you to choose.

To use a second Claude login, set `claude.config_dir` to the folder where Claude Code keeps it. You can create one by starting Claude Code with that folder and logging in with `/login`:

```bash
CLAUDE_CONFIG_DIR=~/.claude-work claude
```

The `defaults` section at the end of the file applies to every profile that doesn't have a value of its own.

### GitHub Projects
The `sources` section lists GitHub projects to follow. Many projects announce vulnerabilities on their own GitHub page without adding them to the public list of vulnerabilities, so `smm` only finds out about those if you [follow the project](02-design.md#following-github-projects). You don't have to write this section yourself because `smm sources suggest` works out which projects your software comes from and asks about each one.

## Changing the Configuration
You can edit the file by hand or use these commands, which leave the rest of the file and your comments as they were:

| Command | What it does |
| --- | --- |
| `smm config list` | shows your systems and every setting, including where each value came from |
| `smm config set claude.model opus` | changes a setting. Add `--defaults` to change it for every profile that doesn't have its own value |
| `smm config unset claude.model` | puts a setting back to its default |
| `smm config add web ssh:web1` | adds a system called `web`. Use `local`, `ssh:<host>`, `k8s:<context>`, a folder or an image to say what it is. Adding `-p` with a new name creates that profile |
| `smm config remove web` | stops checking a system |
| `smm sources` | shows the GitHub projects you follow |
| `smm sources suggest` | suggests projects to follow based on what you run and asks about each one |
| `smm sources add argoproj/argo-cd argocd` | follows a project. The last part is the software's name on your systems, such as the name of its container image |
| `smm sources remove argoproj/argo-cd` | stops following a project |
| `smm doctor` | makes sure that everything still works. Add `--redact` to hide names, addresses and folders if you want to include the result in a bug report |

If you misspell a setting or give it a value it can't use, `smm` tells you what's wrong instead of ignoring it.

## Settings
The defaults suit most people, so you only need this section if you want to change how `smm` behaves. Times are written as a number and a letter: `10m` is ten minutes, `12h` is twelve hours and `7d` is seven days.

| Setting | Default | What it controls |
| --- | --- | --- |
| `claude.config_dir` | - | the folder with the Claude login to use. Leave it empty to use your normal login |
| `claude.model` | `sonnet` | the Claude model that weighs up the evidence |
| `claude.parallel` | `8` | how many questions `smm` can ask Claude at the same time, from 1 to 16. A higher number finishes sooner but uses up your Claude allowance faster |
| `claude.timeout` | `2m` | how long to wait for each answer from Claude |
| `claude.daily_limit` | `none` | the most questions `smm check` can ask Claude in 24 hours, counted separately for each profile. There's no limit unless you set one, which can be useful if you share a Claude account or want to keep some of your allowance for other work. Each check says how many questions it asked, so you can see what it normally needs. When the limit is reached, the vulnerabilities that are left are listed as not assessed and a later check continues with them. `smm explain` isn't counted |
| `find.catch_up` | `2d` | how far back your first check looks. Two days can take about 10 minutes if you have a lot of systems. You can look further back with `smm check --since 14d`. Later checks continue from where the last one stopped, up to 60 days back |
| `fresh_for.sources` | `1h` | how long `smm` reuses a page or list it has downloaded before asking for a newer one |
| `fresh_for.checks` | `25h` | how old your last check can be before `smm status` warns that it's out of date |
| `mute.longest` | `90d` | the longest that `smm mute` can hide something, so that nothing is hidden for good |
| `keep.runs` | `90d` | how long to keep the record of when each check ran and what it covered |
| `keep.downloads` | `30d` | how long to keep downloaded pages and lists that are no longer being used |
| `alerts.on` | `urgent, soon` | only for `smm server`: which [urgencies](02-design.md#alerts) are sent to Slack. `urgent` alone leaves the rest to `smm server status`. `none` sends nothing |
| `alerts.quiet_hours` | `22:00-07:00` | only for `smm server`: when messages wait, as from-until in `alerts.timezone`. The morning message goes when they end. With `none` it goes at 07:00 |
| `alerts.wake_for` | `urgent` | only for `smm server`: whether urgent alerts are still sent during quiet hours. `none` holds them until quiet hours end. What's marked soon always waits for the morning message |
| `alerts.timezone` | `UTC` | only for `smm server`: the time zone of the quiet hours, such as `Europe/London`. Servers usually run in UTC, so set this to your own |
| `collectors.silent_after` | `1d` | only for `smm server`: how long a collector can go without reporting before you're told. Uploaded package lists don't count, because they only come with a release |
| `heartbeat.url` | `none` | only for `smm server`: an address it contacts after each run, such as an Uptime Kuma push monitor or a healthchecks.io check. That service then tells you if the contacts stop, which catches the server itself stopping |
| `server.trusted_proxies` | `none` | only for `smm server`: the addresses of the proxies in front of it, such as `10.0.0.0/8` for a cluster's pods. The server only believes the `X-Forwarded-For` header from these, so that it can tell collectors apart when it limits attempts to join. [Reaching the Server From Outside](#reaching-the-server-from-outside) explains when you need it |

The verdicts and their evidence are always kept, whatever you choose for `keep.runs`, so that you can look back at what happened with `smm history`.

You can also change a setting for a single command with an environment variable. Its name is `SMM_` followed by the setting in capitals, with an underscore in place of the dot:

```bash
SMM_CLAUDE_MODEL=opus smm explain CVE-2021-44228
```

`SMM_PROFILE` chooses the profile in the same way and `SMM_CONFIG` chooses a different settings file. When a setting has been given in more than one place, `smm` uses the environment variable first, then the profile, then `defaults` and finally its own default.

### Raising GitHub's Request Limit
`smm` gets some of its information from GitHub, including the security advisories of any projects you've chosen to follow. GitHub only accepts 60 requests an hour from each internet address unless you're logged in. A check makes one request for every project you follow and a few more for other information, so you can follow roughly 40 projects before you reach the limit. `smm sources suggest` may reach it sooner because it looks at every project behind the software you run.

If that happens, `smm` tells you which projects it couldn't read and includes them again the next time you run it. You can raise the limit to 5,000 requests an hour by giving `smm` a GitHub access token, which it reads from the `GITHUB_TOKEN` or `GH_TOKEN` environment variable. If you already use `gh`, GitHub's own command-line tool, it can supply the token from your existing login:

```bash
GITHUB_TOKEN=$(gh auth token) smm sources suggest
```

This sets the token for that one command. `smm` only sends it to `api.github.com` and never stores it. If you'd rather create a separate token, it doesn't need any permissions because everything `smm` reads there is public.

## Running a Check Every Morning
`smm check` only looks for new vulnerabilities when you run it, so it's worth having your machine run it for you each day. These steps do that at 07:00 on Linux using systemd, which manages background services on most distributions. If you don't have systemd or you're using macOS, you can run `smm check` from cron or launchd instead.

First, create the folder for your own systemd files if it isn't there already:

```bash
mkdir -p ~/.config/systemd/user
```

Save this as `~/.config/systemd/user/smm-check.service`. It tells systemd how to run the check:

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

A command run by systemd doesn't have the settings from your terminal, so check these three things before you continue:

- **`PATH`** has to include the folders that contain `claude`, `kubectl` and `syft`. You can find them by running `which claude kubectl syft`. In this file, `%h` means your home folder, so tools installed with [mise](https://mise.jdx.dev) need `%h/.local/share/mise/shims` adding to the list.
- **`KUBECONFIG`** has to be set if your Kubernetes configuration isn't in `~/.kube/config`. Add another line such as `Environment=KUBECONFIG=%h/.kube/my-cluster`.
- **SSH keys** have to work without anybody typing a passphrase, because nobody is there to do it.

Then save this as `~/.config/systemd/user/smm-check.timer`. It says when to run the check:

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

Now load both files, turn the timer on and run a check straight away to make sure it works:

```bash
systemctl --user daemon-reload
systemctl --user enable --now smm-check.timer
loginctl enable-linger
systemctl --user start smm-check.service
journalctl --user -u smm-check -o cat -e
```

`loginctl enable-linger` lets the timer run when you aren't logged in. The fourth command waits until the check has finished, which can take several minutes the first time. The last one shows what the check printed and you can use it on any other day too. You should see the same result as when you run `smm check` yourself, so if it says that a command or a system couldn't be found, go back to the three things above.

If something needs your attention, `smm` finishes with exit code 1. The service file tells systemd that this is normal. Exit code 2 means that something couldn't be checked, so systemd marks the service as failed and the output says why. `smm status` also says when the last check failed. The next one that works covers what it missed.

## Server Settings
> [!NOTE]
> The server checks the machines whose collectors report to it and the package lists that are uploaded, then sends alerts to Slack. It also checks Kubernetes clusters with a [collector inside them](#covering-a-kubernetes-cluster).

The server runs all the time in a Kubernetes cluster, instead of only when you run a command. It's installed with Helm, a tool that installs software on Kubernetes from a package called a chart. Each release publishes the chart to GitHub's registry, signed the same way as the image.

Before installing, put your Claude login and, for alerts, a Slack webhook in Secrets. The [design](02-design.md#how-the-server-uses-claude) explains which Claude login to use. [Alerts in Slack](#alerts-in-slack) says how to make the webhook. Paste each when asked:

```bash
kubectl create namespace smm
read -rs -p 'Claude login from claude setup-token: ' T; echo; kubectl -n smm create secret generic smm-claude --from-literal=oauth-token="$T"; unset T
read -rs -p 'Slack webhook: ' T; echo; kubectl -n smm create secret generic smm-slack --from-literal=webhook-url="$T"; unset T
```

Then check the chart's signature and install it, with the release you want in place of `1.1.0`:

```bash
gh attestation verify oci://ghcr.io/adegoodyer/charts/smm:1.1.0 -R adegoodyer/save-my-mornings
helm install smm oci://ghcr.io/adegoodyer/charts/smm --version 1.1.0 --namespace smm \
  --set claude.loginSecret=smm-claude --set slack.webhookSecret=smm-slack --set settings.SMM_ALERTS_TIMEZONE=Europe/London
helm test smm --namespace smm
```

The verify step should end by saying the verification succeeded. `helm test` should finish with `Phase: Succeeded`, which means the server answered its health check. A misspelt or wrongly typed setting stops `helm install` with a message that names it, because the chart checks its settings against a schema.

The chart makes the API's token itself and keeps it across upgrades. The notes printed after installing show how to read it. With Argo CD, which can't look up Secrets that already exist when it renders a chart, give your own token and internal token in `token.existingSecret` and `internalToken.existingSecret`. Otherwise Argo CD would make new ones on every sync.

There's no release yet. Until there is, clone this repository and install from its [`charts/smm`](../charts/smm) folder instead, choosing an image built from a change on `master` with `--set image.tag=sha-<commit>`, such as `sha-2a2b49d`. They're listed on the [package's page](https://github.com/adegoodyer/save-my-mornings/pkgs/container/save-my-mornings):

```bash
git clone https://github.com/adegoodyer/save-my-mornings
helm install smm ./save-my-mornings/charts/smm --namespace smm --set image.tag=sha-<commit> \
  --set claude.loginSecret=smm-claude --set slack.webhookSecret=smm-slack
```

To manage the server from your machine, such as to invite a collector, give `smm` its address and API token. The commands read them from `SMM_SERVER` and `SMM_SERVER_TOKEN` or from `--server` and `--token-file`:

```bash
export SMM_SERVER=https://smm.example.com
read -rs SMM_SERVER_TOKEN; export SMM_SERVER_TOKEN
smm server invite monitor
```

`smm server invite` prints a code that works once, within an hour, with the command to run on the machine that the collector will run on. They only send the token over `https`, apart from to `localhost` or to a service inside the same Kubernetes cluster.

These are the chart's settings:

| Setting | Default | What it controls |
| --- | --- | --- |
| `image.tag` | the chart's version | which image to run |
| `every` | `1h` | how long between runs |
| `token.existingSecret` | made by the chart | your own Secret with the API's token, under the key `token`, of at least 32 characters. When it's empty the chart makes one and keeps it across upgrades. With Argo CD give your own |
| `settings` | - | `smm`'s [settings](#settings) as environment variables, such as `SMM_FIND_CATCH_UP: 7d` |
| `persistence.size` | `2Gi` | the size of the volume for its database and downloads |
| `persistence.storageClass` | the cluster's default | the kind of volume |
| `ingress.enabled` | `false` | an Ingress for the API from outside the cluster, with `ingress.host`, `ingress.className`, `ingress.annotations` and, for HTTPS, `ingress.tlsSecret` |
| `slack.webhookSecret` | - | the Secret with a Slack incoming webhook under the key `webhook-url`, which is where alerts go. Without it nothing is sent. [Alerts in Slack](#alerts-in-slack) says how to make one |
| `collectorIngress.enabled` | `false` | a second Ingress that only passes what collectors use, `/collector/v1/`, on a hostname of its own. It takes `collectorIngress.host`, `.className`, `.annotations` and `.tlsSecret`. [Reaching the Server From Outside](#reaching-the-server-from-outside) explains when to use it |
| `networkPolicy.from` | every namespace | which pods may reach the server, as NetworkPolicy peers. Narrow it to your ingress controller's namespace |
| `claude.loginSecret` | - | the Secret with your Claude login under the key `oauth-token` or a Claude Console API key under `api-key`. The investigator and the assessor only start when this is set. You make the login with `claude setup-token` on your own machine and it lasts a year. The [design](02-design.md#how-the-server-uses-claude) explains which to use |
| `claude.version` | a fixed release | the release of Claude Code that the investigator and the assessor download from Anthropic when they start. It never updates by itself |
| `claude.model` | `sonnet` | the Claude model that they use |
| `internalToken.existingSecret` | made by the chart | the Secret with the token that the server shares with the investigator and the assessor, under the key `token`. The chart makes one if this is empty, but Argo CD would replace it on every sync, so give your own with Argo CD |
| `networkPolicy.assessorTo` | any public address | where the assessor may connect, as NetworkPolicy peers. An ordinary network policy can't name websites, so to limit it to Anthropic's addresses use a policy of your network plugin, such as Cilium's `toFQDNs`. It needs `api.anthropic.com`, `platform.claude.com` and `claude.ai`, plus `downloads.claude.ai` for installing Claude Code when it starts |

### Reading Results From the Server
Once collectors report to a server, you can read what it found with the same commands you use for your own checks. `smm login` connects one profile to the server. That profile's `smm status`, `smm history`, `smm explain`, `smm mute` and `smm unmute` then show and change what the server knows, while your other profiles keep checking from your machine. A profile is never both, so that a machine checked both ways doesn't show twice.

To keep your own checks as they are, log in a second profile. Add it to your settings file first, with no systems of its own:

```yaml
profiles:
  personal:
    systems:
      # your own checks, as before
  server:
    systems: []
```

Then log it in. It asks for the server's API token without showing it, checks it and saves it in a file that only you can read:

```bash
smm login https://smm.example.com -p server
```

It should say "Logged in to https://smm.example.com. The server profile now reads from it". If it says the server refused the token, it's the wrong token or the wrong server.

From then on, use `-p server` to read from the server:

```bash
smm status -p server
smm explain CVE-2026-1234 -p server
smm mute curl web-server -p server --for 14d
```

`smm explain` runs on the server and can take a few minutes, because the server builds a case file and asks the collectors anything it needs. A program in a Kubernetes cluster may keep a setting in a Secret, which collectors aren't allowed to read. If a verdict depends on one, `smm explain` offers to read it with your own access. The first time, it asks which context reaches that cluster. A context is an entry in your `kubectl` configuration and `kubectl config get-contexts` lists them. `smm` remembers your choice on this machine. It shows what it found before sending it and the server then uses that answer for seven days. You need to be allowed to list the pods and read the Secrets in that namespace.

To mute something in one container only, give its name as `smm status` shows it, in quotes: `smm mute curl "web-server: shop" -p server`. Muting on this profile changes what the server alerts on, so a muted entry also stops its Slack messages. The `smm server` commands, such as `smm server collectors`, use the login of the profile you're using, so they no longer need `SMM_SERVER` and `SMM_SERVER_TOKEN`. To make the profile check from your machine again, run `smm logout -p server`.

### Alerts in Slack
The server sends what needs you to one Slack channel: urgent problems straight away and anything marked soon in one message each morning. The [design](02-design.md#alerts-in-slack) explains what's sent and when. It sends through an incoming webhook, which is an address that only posts to the channel you choose. Anyone who has it can post there, so keep it in a Secret.

To make one, open https://api.slack.com/apps while logged in to your Slack workspace and follow these steps. They match Slack's screens as of December 2026:

1. Click **Create New App**. Under **From scratch**, choose **Pick features** and click **Continue**. Ignore the panel about a coding agent, which sets up a chat bot.
2. Give the app a name such as `smm` and pick your workspace.
3. On **What it can do in Slack?**, search for `incoming-webhook`, add it under **Bot scopes** and add nothing else. It lets the app post to one channel that you choose. Click **Continue**.
4. On **What it can respond to in Slack?**, add no events, because `smm` only posts and never listens. Click **Continue**, then create the app. Slack installs it in your workspace.
5. On the next screen, leave **Your app credentials** closed and click **Go to App Settings**. `smm` doesn't use the bot token or signing secret.
6. Under **Features** in the menu on the left, open **Incoming Webhooks** and check that **Activate Incoming Webhooks** is on.
7. Under **Webhook URLs for Your Workspace**, if there's no webhook yet, click **Add New Webhook**, choose the channel and click **Allow**.
8. Copy the webhook, which starts with `https://hooks.slack.com/services/`.

If Slack's screens have changed again, what matters is an app with the `incoming-webhook` permission, no events and a webhook for the channel you want.

Save it in a Secret without it appearing on the screen or in your shell history. Paste it when asked:

```bash
read -rs -p 'Webhook URL: ' HOOK; echo
kubectl -n smm create secret generic smm-slack --from-literal=webhook-url="$HOOK"
unset HOOK
```

Then install or upgrade the chart with `--set slack.webhookSecret=smm-slack`. Set the quiet hours to your own time zone in the chart's `settings`, such as `SMM_ALERTS_TIMEZONE: Europe/London`, because the server runs in UTC. The [settings](#settings) table has the other alert settings.

When the server next starts, it sends one message to say that alerts will come to that channel, with a summary of anything already open. To check the webhook at any time, run `smm server test-alert` from your own machine, with the server's address and token set as above. It should say that it sent a message. One headed "This is a test" should then appear in the channel. If it says Slack refused it, the webhook has been removed or mistyped, so make a new one.

### Sending a Package List From CI
Some systems can't run a collector, such as an application deployed by a CI pipeline to a serverless platform. For those, `smm upload` sends the server a list of the packages inside. The list is a CycloneDX document in JSON, an open standard that Syft, Trivy and cdxgen write. The server keeps it until the next upload replaces it and checks it every hour like any machine.

An upload uses a key like a collector's, which can only replace its own list. That way the pipeline never holds the server's API token. Make the key once on your own machine:

```bash
smm server invite shop-api
smm collector join https://smm.example.com smm-K7QX-M2PF-9TRB-W4HJ --file shop-api.json
```

Keep `shop-api.json` as a secret in your CI, such as a GitHub Actions secret. Then delete your copy. If something checks requests before they reach the server, add its headers to the `join` command with `--header`, as for a collector. In the pipeline, make the list and send it. This example uses Syft on an image and GitHub Actions, with the key's file in a secret called `SMM_KEY`:

```yaml
- name: Send the package list to smm
  env:
    SMM_KEY: ${{ secrets.SMM_KEY }}
  run: |
    syft scan ghcr.io/acme/shop-api:${{ github.sha }} -o cyclonedx-json > sbom.json
    printf '%s' "$SMM_KEY" > shop-api.json
    smm upload sbom.json --file shop-api.json
    rm shop-api.json
```

It should print "Sent 214 packages to https://smm.example.com as shop-api", with your own count. If it says the list can't be read, check that the tool wrote CycloneDX JSON and not another format. `smm server collectors` shows the system as a package list with when it was last uploaded. To stop a pipeline uploading, run `smm server remove shop-api`.

The server has no machine to ask about an uploaded system, so it can't run the fixed checks. An inconclusive verdict that needs a setting stays that way and says that it came from an uploaded list.

### Knowing When smm Itself Stops Working
The server tells you in Slack when something about `smm` itself goes wrong: a collector goes quiet, the hourly runs keep failing, a source such as Debian's list can't be read, Claude stops answering or a collector is out of date. Each message says what to do. The [design](02-design.md#alerts-in-slack) lists when each counts. `smm server status` shows the open ones too, under "smm itself".

None of that helps if the server stops, so give it an outside monitor as well. It contacts the monitor's address after each run that finishes. The monitor alerts you if the contacts stop. Two that work:

- **Uptime Kuma**, a monitor you run yourself. Add a monitor of the type **Push**, with **Heartbeat Interval** set to `4200` seconds, which is 70 minutes and a little longer than the server's hourly run. Copy its **Push URL**.
- **healthchecks.io**, a hosted service. Add a check with **Period** `1 hour` and **Grace Time** `15 minutes`, then copy its ping URL.

The address usually holds a token, so put it in a Secret and give the chart its name. Paste the address when asked:

```bash
read -rs -p 'Heartbeat address: ' T; echo; kubectl -n smm create secret generic smm-heartbeat --from-literal=url="$T"; unset T
helm upgrade smm oci://ghcr.io/adegoodyer/charts/smm --version 1.1.0 --namespace smm --reuse-values --set heartbeat.existingSecret=smm-heartbeat
```

After the next run, the monitor should show it as up. If it stays down, look for "the heartbeat couldn't be sent" in the server's log, which says why without showing the address. If the address isn't an `https://` address at all, the server still runs but sends no heartbeat. `smm server status` then says so under "smm itself".

When you copy a push URL from a tool's output into a Secret, check that only the URL went in. Some tools print other messages to the same output, which would then be saved as the address.

### Reaching the Server From Outside
A collector always connects to the server and never the other way round. If the server and every collector are on the same network or the collectors can reach the server through a VPN, there's nothing more to do. This section is for collectors that can't, such as a virtual machine with a cloud provider reporting to a server in your office or at home.

Only one kind of request that the server answers should be reachable from outside:

| Path | Used by | Reachable from outside? |
| --- | --- | --- |
| `/collector/v1/` | collectors, to join, report and answer questions | yes, if collectors are outside your network |
| `/api/v1/` | you, with `smm server` commands and the API token | no. It shows your list of weak spots, so keep it on your own network or VPN |
| `/healthz` | Kubernetes and monitoring | only if your monitoring is outside |

A collector already proves who it is with its own key, which the server checks on every request. It can't get anything from the server except its own questions. Even so, putting something in front of the server that turns away anybody without a second secret keeps strangers from reaching it at all. These are the usual ways, roughly from least to most work:

| Way | What it costs | How the collector fits |
| --- | --- | --- |
| a VPN or a private link between the networks, such as WireGuard or Tailscale | a VPN client on each machine, which can reach more than `smm` unless you limit it | nothing extra: use the server's private address |
| a reverse proxy or Ingress that only passes `/collector/v1/` on its own hostname | a public address. The collector's key is the only check | nothing extra. On Kubernetes, the chart's `collectorIngress` does this |
| an access proxy in front of that, which wants its own token, such as Cloudflare Access with a service token or oauth2-proxy | an account with the provider or a proxy to run | `smm collector join --header` sends the token's headers, read from files or environment variables |
| client certificates at the reverse proxy, called mutual TLS | a certificate authority and a certificate on each machine | not supported yet. Use one of the others |

If the machine can only reach the internet through an outbound proxy, set `HTTPS_PROXY` and the collector uses it.

When there's a proxy in front of the server, tell the server its addresses with the `server.trusted_proxies` setting, such as `SMM_SERVER_TRUSTED_PROXIES: 10.0.0.0/8` in the chart's `settings`, so that it covers the cluster's pods. The server uses the address that a request comes from to limit how often each client can try to join. Behind a proxy, every request comes from the proxy, so the server needs the `X-Forwarded-For` header that the proxy adds to tell clients apart. It only believes that header from the addresses you list, because anybody can write one. Without the setting, every collector counts as the same client, which only matters if several of them join in the same minute.

#### An Example With a Cloudflare Tunnel
This example uses Cloudflare, which can carry traffic from the internet into your network through a tunnel that your network opens, so no port is opened in your firewall. Cloudflare Access is its login service. A service token is a pair of values that a program sends instead of a person logging in. Any similar service works the same way.

1. In Cloudflare's Zero Trust dashboard, make a service token under **Access > Service credentials** and keep its Client ID and Client Secret.
2. Add a public hostname to your tunnel, such as `smm-collect.example.com`, that sends requests to your Ingress controller. If your tunnel lets you set a path, give it `^/collector/v1/`.
3. Add an Access application for that hostname whose only policy lets in that service token, with the action Service Auth. No person needs to log in there.
4. Install the chart with `collectorIngress.enabled=true` and `collectorIngress.host=smm-collect.example.com`. Set `SMM_SERVER_TRUSTED_PROXIES` to your cluster's pod range.
5. On the collector's machine, save the Client ID and Client Secret in two files that only the `smm` user can read, such as `/var/lib/smm/access-id` and `/var/lib/smm/access-secret`. Then join with `--header`, as [Joining and Starting It](#joining-and-starting-it) shows.

A request without the token never reaches your network. One with the token still needs a collector's key to do anything.

### Running a Collector
A collector is `smm` running on a Linux server or virtual machine, where it reports what the machine runs to the server and answers the server's questions about settings. It needs no administrator rights and the server never connects to it, so no port has to be opened in a firewall.

#### Installing It
Each release has packages for Debian and Ubuntu (`.deb`), Rocky Linux, Fedora and RHEL (`.rpm`) and Alpine (`.apk`), for both amd64 and arm64 processors. They're on the [releases page](https://github.com/adegoodyer/save-my-mornings/releases). There's no release yet, so until there is, build the packages on your own machine with `task release:snapshot` in a copy of this repository. They're written to the `dist/` folder.

Every package from a release is signed by the workflow that built it, through GitHub's attestations. Before you install one, check it with the GitHub CLI. It should say that verification succeeded:

```bash
gh attestation verify smm_1.1.0_amd64.deb -R adegoodyer/save-my-mornings
```

Then install it with the system's own package manager:

```bash
sudo apt install ./smm_1.1.0_amd64.deb          # Debian and Ubuntu
sudo dnf install ./smm-1.1.0-1.x86_64.rpm        # Rocky Linux, Fedora and RHEL
sudo apk add --allow-untrusted smm_1.1.0_x86_64.apk   # Alpine
```

`--allow-untrusted` is needed on Alpine because `apk` only knows the signing keys of Alpine's own packages. The attestation is what shows that the file came from this repository.

The package sets up these things and nothing else:

| What | Why |
| --- | --- |
| `/usr/bin/smm` | the program itself |
| a system user called `smm`, which can't log in and has no administrator rights | so the collector can't read anything that ordinary users can't |
| `/var/lib/smm`, which only that user can read | where the collector keeps its key |
| the `smm-collector` service, for systemd or for OpenRC on Alpine | runs the collector all the time. It's left off, because it can't do anything until the machine has joined a server |

The systemd service makes the whole filesystem read-only for the collector, which is all it needs. It also stops the collector from gaining any privileges. Upgrading the package restarts the collector if it's running. Removing it stops the collector but keeps the key and the user, so reinstalling carries on where it left off. On Debian and Ubuntu, `sudo apt purge smm` deletes those too. On other systems, delete `/var/lib/smm` and the `smm` user yourself.

#### Joining and Starting It
On your own machine, get a code for it. The name is how the machine appears in what `smm` shows, so use something you'll recognise, such as `web-server`:

```bash
smm server invite web-server
```

Back on the machine, join the server with that code as the `smm` user. It should say that it joined and where it keeps its key:

```bash
sudo -u smm smm collector join --file /var/lib/smm/collector.json https://smm.example.com smm-K7QX-M2PF-9TRB-W4HJ
```

On Alpine without `sudo`, use `su -s /bin/sh smm -c 'smm collector join --file /var/lib/smm/collector.json https://smm.example.com smm-K7QX-M2PF-9TRB-W4HJ'` instead.

If something checks requests before they reach your server, such as Cloudflare Access, an OAuth proxy or a company gateway, add the headers it needs with `--header`. Each one is `Name=file:/path` or `Name=env:VARIABLE`. The collector reads the value from there every time it talks to the server, so the secret isn't copied into its settings. For example, for a Cloudflare Access service token whose ID and secret are in files that only the `smm` user can read:

```bash
sudo -u smm smm collector join --file /var/lib/smm/collector.json https://smm.example.com smm-K7QX-M2PF-9TRB-W4HJ \
  --header CF-Access-Client-Id=file:/var/lib/smm/access-id --header CF-Access-Client-Secret=file:/var/lib/smm/access-secret
```

If the machine can only reach the internet through a proxy, set `HTTPS_PROXY` as you would for any other program and the collector uses it.

Then start the collector and look at what it says:

```bash
sudo systemctl enable --now smm-collector
journalctl -u smm-collector -n 20
```

On Alpine, use `rc-update add smm-collector && rc-service smm-collector start` and look in `/var/log/smm-collector.log`.

You should see `reported this machine to https://smm.example.com`. On your own machine, `smm server collectors` should show it as last heard from just now. After the server's next hourly run, `smm server status` includes it. If the collector stops with "this collector was removed", it was removed with `smm server remove` and has to join again with a new code. If it says the server doesn't know its key, check that the join used `--file /var/lib/smm/collector.json`, which is where the service looks.

`smm collector run --once` reports, answers anything waiting and stops, if you'd rather start it from a timer than keep it running. Questions about settings then wait until the timer next runs, so verdicts that need a setting stay inconclusive for longer.

#### Reporting the Containers on a Docker Machine
If the machine runs containers with Docker, the collector can report what's in each one too, so that a vulnerability in a container's software is found like any other. Without this, `smm server status` says the machine runs containers that aren't covered.

It reads the containers through Docker's socket and what's inside each image with Syft, the same scanner `smm check` uses for images. Anyone who can use Docker's socket can take control of the machine, so this is off unless you turn it on. Turning it on gives the collector's user that power. If you'd rather not, a Docker socket proxy that only allows reading, such as Tecnativa's docker-socket-proxy with `CONTAINERS=1` and `IMAGES=1`, keeps it to reading. You'd then point `DOCKER_HOST` at the proxy's socket.

To turn it on, install Syft from https://github.com/anchore/syft#installation, add the collector's user to the `docker` group, set the option and restart the collector:

```bash
sudo usermod -aG docker smm
echo 'SMM_COLLECTOR_DOCKER=true' | sudo tee /etc/default/smm-collector
sudo systemctl restart smm-collector
journalctl -u smm-collector -n 20
```

On Alpine, put `export SMM_COLLECTOR_DOCKER=true` in `/etc/conf.d/smm-collector` instead and restart it with `rc-service smm-collector restart`.

The log should say that it reported the machine. After the server's next hourly run, `smm server status` lists each container as a system of its own, named after the machine and the container, such as `web-server: shop-api`. The collector reports again whenever a container starts, stops or runs a different image. If it says the containers couldn't be read, check that `syft` is installed and that the `smm` user is in the `docker` group. Group changes only apply after the restart.

The collector itself needs very little memory, but Syft needs much more for the short time it takes to read an image. In our measurements it used about 270 MB for a 160 MB image and about 800 MB for a 1.4 GB one. It reads the images of all the running containers each time the collector reports, which is once a day and whenever packages or containers change. If the machine has 1 GB of memory or less, add some swap space, because otherwise it could run out of memory while an image is being read.

#### Running the Collector in a Container
On a machine where you'd rather not install a package, run the collector as a container instead. Its image is `ghcr.io/adegoodyer/save-my-mornings-collector`, signed like the server's. It reads the machine rather than itself, because it runs the same script in the machine's own root, which is mounted read-only. It runs as root inside the container, because reading the machine that way needs it, but the machine is mounted read-only so nothing on it changes.

Join once, with the key kept in a folder on the machine that only root can read:

```bash
sudo install -d -m 0700 /var/lib/smm
sudo docker run --rm --network host -v /var/lib/smm:/var/lib/smm ghcr.io/adegoodyer/save-my-mornings-collector:1.1.0 collector join https://smm.example.com smm-K7QX-M2PF-9TRB-W4HJ
```

Then start it. `--pid host` and `--network host` let it see the machine's programs and open ports, `/:/host:ro` is the machine's root and the Docker socket is only needed for `--docker`:

```bash
sudo docker run -d --name smm-collector --restart unless-stopped --network host --pid host \
  -v /:/host:ro -v /var/lib/smm:/var/lib/smm -v /var/run/docker.sock:/var/run/docker.sock \
  ghcr.io/adegoodyer/save-my-mornings-collector:1.1.0 collector run --docker
docker logs smm-collector
```

The log should say that it reported the machine. Leave out the socket and `--docker` if you don't want its containers read.

#### Without a Package
On a Linux system that none of the packages suit, copy the `smm` binary from a release's `.tar.gz` download to `/usr/local/bin`, then make the same user and folder that a package would:

```bash
sudo useradd --system --user-group --home-dir /var/lib/smm --shell /usr/sbin/nologin smm
sudo install -d -m 0700 -o smm -g smm /var/lib/smm
```

The systemd service that the packages install is in this repository's [`packaging`](../packaging) folder. Copy `smm-collector.service` to `/etc/systemd/system/`, change `/usr/bin/smm` in it to `/usr/local/bin/smm` and run `sudo systemctl daemon-reload` before joining and starting it as above.

### Covering a Kubernetes Cluster
A collector can also run inside a Kubernetes cluster and report everything that runs there: each container with the packages inside it, how it can be reached and the kernel of the machines that the cluster is made of, which are called nodes. It's installed with a Helm chart of its own, `smm-collector`, in each cluster that you want covered. The server can be in the same cluster, in another one or anywhere else that the cluster can reach.

The chart installs these parts:

| Part | What it does | What it may read |
| --- | --- | --- |
| the collector | asks the Kubernetes API what's running and reports it to the server | the lists of pods, services, nodes and routes, plus a few settings by name. Never Secrets |
| the scanner, in the same pod | fetches each running image one at a time from its registry and lists the packages in it | only what a registry gives it |
| one small pod on each Linux node | reads the kernel's version, which of its parts, called modules, are loaded or could be and what the processor can do | an ordinary container's view, plus the node's `/lib/modules` folder read-only |

If the cluster has Trivy Operator, a scanner that some clusters already run, its package lists are used first to save the scanner that work.

#### Installing It
You join the server from your own machine and give the cluster the file that this writes. First get a code. The name is how the cluster appears in what `smm` shows, so use something you'll recognise:

```bash
smm server invite homelab
```

Join with that code within an hour, which writes the collector's key to a file in the current folder. Then put the file in a Secret in the cluster and delete it. If you use several clusters, add `--context` to each `kubectl` command and `--kube-context` to each `helm` command:

```bash
smm collector join --file collector.json https://smm.example.com smm-K7QX-M2PF-9TRB-W4HJ
kubectl create namespace smm-collector
kubectl -n smm-collector create secret generic smm-collector --from-file=collector.json
rm collector.json
```

Now check the chart's signature and install it, with the release you want in place of `1.2.0`. The verify step should end by saying the verification succeeded:

```bash
gh attestation verify oci://ghcr.io/adegoodyer/charts/smm-collector:1.2.0 -R adegoodyer/save-my-mornings
helm install smm-collector oci://ghcr.io/adegoodyer/charts/smm-collector --version 1.2.0 \
  --namespace smm-collector --set join.secret=smm-collector
helm test smm-collector --namespace smm-collector
```

`helm test` should finish with `Phase: Succeeded`, which means the server knows the collector's key. There's no release yet. Until there is, clone this repository and install from its [`charts/smm-collector`](../charts/smm-collector) folder with `--set image.tag=sha-<commit>`, an image built from a change on `master`.

Then look at what the collector says:

```bash
kubectl -n smm-collector logs deploy/smm-collector -c collector
```

You should see `reported this cluster to https://smm.example.com` within about two minutes, as it waits up to 90 seconds for the pods on the nodes. The first report often has few images, because they're still being scanned. It reports again as the scans are done, which can take an hour or more on a large cluster. Images that aren't scanned yet or can't be are shown as not checked, with the reason.

#### When the Server Is in the Same Cluster
The collector can use the server's service, so nothing has to leave the cluster and the server needs no Ingress. Set the address with `server`, such as `--set server=http://smm.smm.svc:8080` for a server called `smm` in the namespace `smm`. It's used instead of the one in the key's file, so you can join through a port-forward to `http://localhost:8080`.

`smm` only accepts plain `http` for names that end in `.svc` or `.svc.cluster.local`, which only work inside a cluster. Anyone who can read the traffic between pods could copy the collector's key and send false reports with it, so use the server's `https` address if it has one.

#### Private Images
The scanner fetches images from their registry itself, so it needs a login for the private ones. There are two ways to give it one.

**A login that lasts.** For registries such as Harbor, GitHub's or Docker Hub, put the login in a Secret and set `scanner.registrySecret` to its name. This example is for GitHub's. It expects a token that can only read packages in the variable `TOKEN`:

```bash
kubectl -n smm-collector create secret docker-registry registry-login --docker-server=ghcr.io --docker-username=acme --docker-password="$TOKEN"
```

**The pod's identity.** Amazon ECR, Google Artifact Registry and Azure Container Registry only give out logins that end within hours, so one in a Secret soon stops working. Clusters in those clouds can give a pod an identity instead, which is a role or account that the cloud recognises it by. The scanner swaps that for a new login whenever it needs one.

You set the identity up in your cloud and then tell the chart about it. Give it permission to pull images and nothing else, because the collector runs in the same pod and has the same identity. In these examples the chart is installed as `smm-collector` in the namespace `smm-collector`, so its service account, the name that the pod runs under, is also called `smm-collector`:

| Cloud | Permission | How the pod gets the identity |
| --- | --- | --- |
| Amazon EKS with Pod Identity | the policy `AmazonEC2ContainerRegistryPullOnly` on a role | `aws eks create-pod-identity-association` with that role, the namespace and the service account. The chart needs no setting |
| Amazon EKS with a role for the service account | the same | set `serviceAccount.annotations` to `eks.amazonaws.com/role-arn: <the role's ARN>` |
| Google GKE with Workload Identity | the role `roles/artifactregistry.reader` | give that role to the service account directly or set `serviceAccount.annotations` to `iam.gke.io/gcp-service-account: <the Google account's address>` |
| Azure AKS with Workload Identity | the role `AcrPull` on the registry | set `serviceAccount.annotations` to `azure.workload.identity/client-id: <the identity's client ID>` and `podLabels` to `azure.workload.identity/use: "true"` |

On Amazon and Google, a pod without an identity of its own may be able to use its node's, which can usually pull images already. The scanner then uses that, so check whether private images are covered before you set anything up.

Restart the pod after a change with `kubectl -n smm-collector rollout restart deployment smm-collector`. Images that still can't be read are listed by `smm server status` with the reason, such as a role that may not pull.

A login is only fetched for addresses that the cloud runs itself, such as `<account>.dkr.ecr.<region>.amazonaws.com`, so it can't be sent anywhere else. A registry behind a domain name of your own needs a login in a Secret. If there's a login for the same registry in the Secret, that one is used.

This follows each cloud's documentation and is tested against imitations of their services, but it hasn't been tried on the real ones yet. If it doesn't work for you, please open an issue.

#### Clusters With Stricter Rules
Some clusters don't let a pod mount a folder of its node, which the pods on the nodes do with `/lib/modules`. That's so in a namespace with Kubernetes' `baseline` or `restricted` pod security level, which Talos Linux uses by default. It's also so on OpenShift and GKE Autopilot. The pods on the nodes then don't start and this shows fewer under `CURRENT` than under `DESIRED`:

```bash
kubectl -n smm-collector get daemonset smm-collector-node
```

There are two ways to solve it:

- **Give the namespace an exception.** On a cluster that uses pod security levels, that's a label on it. It applies to every pod in the namespace, so keep the namespace for the collector alone:

  ```bash
  kubectl label namespace smm-collector --overwrite pod-security.kubernetes.io/enforce=privileged
  ```

- **Leave the mount out** with `--set nodes.modules=false`. Only modules that are loaded are known then, so a vulnerability in one that isn't loaded can't be ruled out.

On OpenShift, also set `podSecurityContext.runAsUser`, `podSecurityContext.runAsGroup` and `podSecurityContext.fsGroup` to `null`, because it chooses those itself. This chart hasn't been tried on OpenShift or GKE Autopilot yet.

#### Settings of the Chart
These are the ones you're most likely to change. The chart's [`values.yaml`](../charts/smm-collector/values.yaml) has the rest:

| Setting | Default | What it does |
| --- | --- | --- |
| `join.secret` | none, so it has to be set | the Secret with the file that `smm collector join` wrote, under the key `collector.json` |
| `server` | the address in that file | the server's address |
| `headersSecret` | none | a Secret whose keys become environment variables, for headers that you joined with as `--header Name=env:VARIABLE` |
| `scanner.enabled` | `true` | whether images are scanned. Without it, only those that Trivy Operator has a list for are checked |
| `scanner.registrySecret` | none | a Secret with the logins for your private registries, of the type that `kubectl create secret docker-registry` makes. See [Private Images](#private-images) |
| `serviceAccount.annotations` | none | the identity that your cloud gives the pod, to read private images in its registry |
| `podLabels` | none | more labels for the collector's pod, which Azure needs for the same purpose |
| `scanner.resources` | a memory limit of 1 GB | an image of about 1 GB needed 460 MB. If the log says that the scanner stopped, raise the limit |
| `nodes.enabled` | `true` | whether a pod runs on each node |
| `nodes.modules` | `true` | whether those pods mount `/lib/modules` |
| `persistence.enabled` | `false` | keep the package lists on a volume. Without one, every image is scanned again after a restart, which can run into the download limits of a registry such as Docker Hub |
| `configMaps` | none | names of more ConfigMaps to read. The collector may read the usual ones of Argo CD, Cilium and CoreDNS, but yours may have other names |
| `dns` | the cluster's own | the address of a DNS server outside the cluster, to tell which of your routes lead to it from the internet. It's sent the names of your routes |
| `env` | none | more environment variables, such as `HTTPS_PROXY` |

#### Pods That Come and Go
Pods that only run for a short time, such as CI jobs and scheduled jobs, get a new name each time. The collector lists them without the made-up part, so a pod called `ci-runner-x7k2m` appears as `ci-runner`. It keeps reporting them for two days after the last one ran, so their vulnerabilities don't disappear and come back with every job. If you remove such a job for good, what's open on it closes after those two days.

It looks every 15 minutes, so a job that's shorter than that can be missed.

If two versions of the same thing run at once, the newest has the plain name. The others have their image's name and tag added, such as `ci-runner, container build (golang:1.26)`.

#### What Isn't Covered
- **Private images that the scanner has no login for** are shown as not checked. [Private Images](#private-images) explains how to give it one. The same goes for images that nodes fetch through a mirror when the scanner can't reach the original registry.
- **The packages of the nodes' own system** aren't read. If you look after that system yourself, install the [machine collector](#running-a-collector) on the nodes as well.
- **Windows nodes** and ones that can't run the pod, such as AWS Fargate's, only have what Kubernetes says about them.

These are planned for later steps:

| Setting | What it will control |
| --- | --- |
| `alerts.remind_after` | how long to wait before reminding you about something that hasn't been fixed. `never` by default |

## What You Can't Change
Some things are deliberately not settings. If they were, you'd have to read somebody's configuration before you could trust a verdict. These are always true:

- A system is only reported as **not affected** when there's evidence for it.
- Claude can't connect to your systems or run anything on them. `smm` collects the information and only sends Claude the parts that are relevant.
- When Claude researches a vulnerability on the web, it isn't told what you run.
- `smm` only reads from your systems and never changes them.
- One profile never sees another's systems or history. They only use the same Claude login if you haven't given them separate ones.
- Collectors can only run a fixed list of read-only checks.
