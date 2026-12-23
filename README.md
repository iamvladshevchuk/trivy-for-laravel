# Trivy for Laravel

`php artisan trivy:report` scans your app's container, the images it runs with and its host for high and critical
vulnerabilities with [Trivy](https://trivy.dev), and sends one brief Telegram message:

❌ **170 fixable, 48 waiting**

> **MySQL:** 163 fixable, 39 waiting<br>
> **Redis:** 7 fixable, 9 waiting<br>
> **Host:** scan failed

| | Meaning |
|---|---|
| ❌ | You can fix something now: update a package, or move to the candidate image. |
| ❔ | Nothing to fix was found, but a scan or a check is incomplete, so this is not a clean result. |
| ⚠️ | There are vulnerabilities, but no fix you can apply yet. |
| ✅ | No high or critical vulnerabilities. |

The first state that applies wins.

**What is counted.** Each vulnerability counts once per target, by its id, however many packages, binaries or
[programs](#programs) have it.

- In a `rootfs` target it is fixable when at least one of its packages has a fixed version. A fix inside a compiled Go or
  Rust binary does not count, because you cannot install it.
- In an `image` target it is fixable when the candidate image does not have it at all. While one package or binary of the
  candidate still has it, it waits.
- In a `rootfs` target, installed kernels that are not running do not count: `linux-image-*`, `linux-modules-*`,
  `linux-headers-*` and `linux-tools-*` packages of another release than `uname -r`. A container sees the release of its
  host. After a kernel update the running kernel still counts until you reboot. When the image package of the running kernel
  is not found, as in a container or with a custom kernel, every kernel counts. Packages without a release in their name,
  such as `linux-tools-common` and `linux-libc-dev`, always count. The output of the command says how many vulnerabilities
  this leaves out, such as `12 only in kernels that are not running`. The message does not.

**What is ruled out.** A vulnerability is left out only with proof. The output of the command says how many were, and why,
in the line of the target, and its first line gives the total:
`Host: 325 waiting (314 ruled out: 313 already fixed, 1 by exception)`. The Telegram message shows neither: it says
`Host: 325 waiting`, and it can be ✅ when every vulnerability was ruled out.

- **Already fixed**: the running kernel of an Ubuntu 24.04 `rootfs` target has the fix, but the data that Trivy reads does not
  say so yet. The [Ubuntu CVE tracker](https://git.launchpad.net/ubuntu-cve-tracker) must give the status `pending` or
  `released` for that release and kernel source package, with a version that is not newer than the installed one. Any other
  status, such as `ignored`, `deferred`, `needed` or `not-affected`, changes nothing. Neither does the tracker when another
  package has the vulnerability too, or when `uname` does not match the installed kernel package.
- **By exception**: you listed it under [exceptions](#exceptions).

Without proof a vulnerability still counts, and the line of the target ends with the reason. The icon and the exit code stay
the same:

- `fix check incomplete`: the tracker was down, slow or gave an unexpected answer, or a vulnerability of the kernel could not
  be looked up, because a kernel package of another version has it too. That is normal between a kernel update and the reboot,
  when `linux-tools-common` is already newer. It is also shown when other packages leave nothing to look up. The output of the
  command says how many are missing. A vulnerability that the tracker does not have is no failure.
- `running kernel not recognised`: the system has `linux-image-*` packages, but none is of the running kernel, or on Ubuntu
  24.04 its version does not match `uname`. An ordinary container has no such package and does not show this.

A message that would be longer than the 4,096 characters of Telegram leaves out the last targets and ends with
`… and 3 more`. The first line still counts every target.

A scan is incomplete when Trivy fails or times out, when it finds no system packages (no packages at all for
`'pkg_types' => ['library']`), or when the operating system is past its end of life. Its findings are not counted. When only
the candidate image cannot be scanned, the findings of your image are kept as waiting, and the line ends with
`candidate check incomplete`. The reason goes to Laravel's exception handler, and the command exits with 1, as it does when
the message cannot be sent.

Trivy finds nothing for PHP and Redis when they are compiled, as in their official images, nor for the MySQL server and
Google Chrome packages of their vendors. List them as [programs](#programs) to check them too.

## Install

```json
"repositories": [
    {"type": "vcs", "url": "https://github.com/iamvladshevchuk/trivy-for-laravel"}
]
```

```sh
composer require iamvladshevchuk/trivy-for-laravel:^0.3
php artisan vendor:publish --tag=trivy-for-laravel-config
```

Copy the Trivy binary into your app's image, pinned by digest:

```dockerfile
COPY --from=ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 /usr/local/bin/trivy /usr/local/bin/trivy
```

> [!WARNING]
> Never use Trivy 0.69.4, 0.69.5 or 0.69.6: those releases were compromised. Keep the digest, because a tag can be moved.

The user that runs the command, usually `www-data`, must own the cache directory. Create it in the image, and a new named
volume mounted there gets the same owner. For a bind mount, run `chown` on the host folder.

```dockerfile
RUN install -d -o www-data -g www-data /var/cache/trivy
```

`HOME` must be a folder this user can read, because Trivy looks there for registry logins. A scheduler started by root
often keeps `HOME=/root`, and then every image scan fails. Set it for that process, for example `HOME=/var/www`.

## Configure

```dotenv
TRIVY_REPORT_CACHE_DIR=/var/cache/trivy
TRIVY_REPORT_TELEGRAM_TOKEN=
TRIVY_REPORT_TELEGRAM_CHAT_ID=
TRIVY_REPORT_TELEGRAM_TOPIC_ID=
```

`TRIVY_REPORT_BINARY` (default `/usr/local/bin/trivy`) and `TRIVY_REPORT_TIMEOUT` (seconds per scan, default 900) are
optional. List the targets in `config/trivy-for-laravel.php`:

```php
'targets' => [
    ['type' => 'rootfs', 'name' => 'App', 'path' => '/', 'skip_files' => ['/usr/local/bin/trivy']],
    ['type' => 'image', 'name' => 'Redis', 'image' => 'redis:8.2.1-alpine', 'candidate' => 'redis:8-alpine'],
    ['type' => 'rootfs', 'name' => 'Host', 'path' => '/host', 'pkg_types' => ['os']],
],
```

- `rootfs` also takes `skip_dirs`. Skip the Trivy binary, or its own findings are reported.
- `image` is the reference you deploy, and `candidate` the tag you would move to. Both are read from the registry; the
  Docker socket is not needed. Let `candidate` follow the newest supported line, such as `redis:8-alpine` and not
  `redis:8.6-alpine`: a candidate on an old line never clears the warning once that line loses support.
- For the host, mount only what Trivy reads, read-only: `/etc/os-release` at `/host/etc/os-release` and
  `/var/lib/dpkg` at `/host/var/lib/dpkg`. A Debian host also needs `/etc/debian_version`.

**Telegram ids.** Create a bot with [@BotFather](https://t.me/BotFather), add it to the group, send `/start@your_bot`
in the topic, and open `https://api.telegram.org/bot<token>/getUpdates`. `message.chat.id` is the chat id, and
`message.message_thread_id` is the topic id. Leave the topic id empty for a chat without topics.

### Exceptions

Any target takes a list of vulnerabilities that you checked and that do not apply:

```php
['type' => 'rootfs', 'name' => 'Host', 'path' => '/host', 'pkg_types' => ['os'], 'exceptions' => [
    ['id' => 'CVE-2026-3886', 'package' => 'qemu-guest-agent', 'reason' => 'The bug is in virtio-gpu, which the guest agent does not contain.'],
]],
```

All three keys are required, and the command stops with an error without a reason. The ID and the package must both be equal
to what Trivy reports. When another package has the same vulnerability, it still counts. For an image, an exception applies to
the candidate too. For a [program](#programs), the package is its name, such as `mysql`.

### Programs

```php
'targets' => [
    ['type' => 'rootfs', 'name' => 'App', 'path' => '/', 'programs' => ['php']],
    ['type' => 'image', 'name' => 'Redis', 'image' => 'redis:8.10.2-alpine', 'candidate' => 'redis:8-alpine', 'programs' => ['redis']],
],
```

The output of the command also names the release to move to. The Telegram message leaves that out:

```
❌ 2 fixable, 133 waiting
App: 1 fixable, 124 waiting (PHP 8.5.14 is out)
Redis: 1 fixable, 9 waiting (Redis 8.10.5 is out)
```

`php` is only for the path `/`, and it is the PHP that runs the command. `redis`, `mysql` and `chrome` are for images.
Each program gets two checks:

1. **Known high and critical vulnerabilities** of its exact version.
2. **A newer security release**, or a release line without support. This counts as one finding, even when no severity is
   published yet.

| | Version | Known vulnerabilities | Newer security release |
|---|---|---|---|
| `php` | the running PHP | Trivy, Bitnami data | php.net: a release of the same branch tagged "security" |
| `redis` | `REDIS_VERSION` of the image | Trivy, Bitnami data | GitHub: release notes of the same line with security fixes; endoflife.date: support |
| `mysql` | the `mysql-community-server` package | NVD | endoflife.date and the candidate image: any newer release of the same line; endoflife.date: support |
| `chrome` | the `google-chrome-stable` package | NVD | Google's version history: any newer stable release for Linux |

A PHP finding is fixable when a fixed version exists, and a newer PHP release always is. For an image, a known vulnerability
is fixable when the candidate does not have it. A newer release is fixable when the candidate has a security release that
your image lacks, or leaves the unsupported line.

The vulnerability data for Redis can lag behind on new release lines, so "nothing known" proves little there: the release
check is the real signal. MySQL critical patches, such as 9.7.4.1, reach the image before endoflife.date and NVD, so the
candidate of a `mysql` image is read even when nothing else is found.

These sources answer "nothing found" for a name they do not know. So each lookup also asks for an old version with known
vulnerabilities, and the check is incomplete when nothing is found for it. It is also incomplete when a source is down or the
version is not found. The line then names the program, as in `PHP check incomplete`, and keeps the findings of the other
checks.

**What is sent.** Only the program name and its version, or its release line, in `GET` requests to `www.php.net`,
`api.github.com`, `endoflife.date`, `versionhistory.googleapis.com` and `services.nvd.nist.gov`. No key is used, and the user
agent is `trivy-for-laravel`. For an Ubuntu 24.04 kernel, only the IDs of its vulnerabilities go to `git.launchpad.net`. As with any request, the source sees the address of your server.

## Run

The package schedules nothing. In `routes/console.php`:

```php
Schedule::command('trivy:report')
    ->dailyAt('06:00')
    ->onOneServer()
    ->withoutOverlapping(60)
    ->runInBackground();
```

If each server scans its own host, replace `onOneServer()` with a lock per server. Otherwise servers that share a cache
store share the lock too, and only the first one is scanned:

```php
    ->createMutexNameUsing('trivy-report-'.gethostname())
```

**Run time.** An app and the MySQL, Redis and Chrome images with their candidates and programs took 2 minutes 41 seconds
with an empty cache. NVD allows 5 requests in 30 seconds without a key, so there is a pause of 6 seconds before each one. When
sources are slow, a run can take several minutes more.

The first run on an Ubuntu 24.04 host with 638 open kernel vulnerabilities also took 91 seconds for the CVE tracker: one file
of about 110 KB for each, four at a time, 69 MB in total. The lookups stop after about 2 minutes, or when three groups of four
fail in a row, with a pause of 5 and then 10 seconds between them. The next run goes on with the rest, and leaves those that
failed to the end. A fix is remembered for 5 to 7 days, not equally long for each vulnerability, so that they are not all asked again
on the same run. Any other answer is asked again after 60 hours or a kernel update.

Laravel throws away the output of a scheduled command. To keep it, with the number of vulnerabilities that were ruled out,
add `->appendOutputTo(storage_path('logs/trivy-report.log'))`.

Run it by hand at any time with `php artisan trivy:report`. While a run is going, a second one with the same hostname and
cache store stops at once and exits with 1.

### When a scan fails

The exception names the exit code and a few known causes, such as `permission denied`. It never quotes Trivy, whose
output can hold a proxy password. To see the full error, run Trivy as the same user, with the same `HOME`:

```sh
env -i PATH="$PATH" HOME=/var/www trivy image --config=/dev/null --ignorefile=/dev/null --scanners=vuln \
    --severity=HIGH,CRITICAL --cache-dir=/var/cache/trivy --image-src=remote redis:8.2.1-alpine
```

For a folder, use `trivy rootfs`, drop `--image-src` and end with the path. Add `--debug` for more.

## Needs

- About 420 MB of memory for Trivy at the peak, and 3.4 GB of disk for the cache. The answers of the CVE tracker add less than 1 MB, in the folder
  `trivy-for-laravel` of the cache directory.
- No higher PHP `memory_limit`: Trivy returns only package counts and findings. For a host with 2,494 packages and 8,080
  findings that is 0.7 MB instead of 54 MB, and PHP peaks below 40 MB. With an old `chrome` it peaks at about 50 MB.
- About 2 GB of temporary space (`TMPDIR`) on a cold run.
- The cache on a disk volume, so that it survives a deploy and does not fill the memory.
- Outgoing access to the image registries, to `api.telegram.org`, to `git.launchpad.net` for an Ubuntu 24.04 host, and to the sources of
  your [programs](#programs).

## Security

Trivy runs without your app's environment: it gets only `PATH`, `HOME`, `TMPDIR` and the proxy variables. It ignores any
`trivy.yaml` and `.trivyignore`, so neither can hide a finding. Only three things leave out a finding: your `exceptions`, the
Ubuntu CVE tracker and the rule that installed kernels which are not running do not count. The Telegram message does not
show how many they left out. Only the output of the command does.

The bot token never appears in the output or in exceptions. It is part of the Telegram URL, so the message is sent with a
separate HTTP client that fires no Laravel events: Telescope and Sentry breadcrumbs do not see it. A tool that hooks into
Guzzle or cURL itself still can.

## Not covered

- Fixes that the CVE tracker knows for other Ubuntu releases, other distributions, or packages other than the running kernel.
  Those vulnerabilities keep counting until Trivy's data has the fix.
- Any other program without a package that Trivy knows: one that is compiled, or installed from a vendor's package. PECL
  extensions and Redis modules are examples.
- PHP from a Linux distribution. Trivy already checks its package, and `php` would report fixes the distribution has
  backported.
- A MySQL release that neither endoflife.date nor your candidate image has yet, and an NVD entry without a score or a version
  range.
- The policy behind "unsupported". It comes from endoflife.date, and a project may still publish fixes for such a line.
- Distributions without a stable release. Debian sid, for example, shows no findings, so it always looks clean.
- npm packages, when `node_modules` is not in the image. The same goes for anything else that is built elsewhere.
- Vulnerabilities below high severity, secrets and misconfigurations.

## License

MIT
