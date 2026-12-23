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
  such as `linux-tools-common` and `linux-libc-dev`, always count.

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
agent is `trivy-for-laravel`. As with any request, the source sees the address of your server.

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

- About 420 MB of memory for Trivy at the peak, and 3.4 GB of disk for the cache.
- No higher PHP `memory_limit`: Trivy returns only package counts and findings. For a host with 2,494 packages and 8,080
  findings that is 0.7 MB instead of 54 MB, and PHP peaks below 40 MB. With an old `chrome` it peaks at about 50 MB.
- About 2 GB of temporary space (`TMPDIR`) on a cold run.
- The cache on a disk volume, so that it survives a deploy and does not fill the memory.
- Outgoing access to the image registries, to `api.telegram.org` and to the sources of your [programs](#programs).

## Security

Trivy runs without your app's environment: it gets only `PATH`, `HOME`, `TMPDIR` and the proxy variables. It ignores any
`trivy.yaml` and `.trivyignore`, so neither can hide a finding.

The bot token never appears in the output or in exceptions. It is part of the Telegram URL, so the message is sent with a
separate HTTP client that fires no Laravel events: Telescope and Sentry breadcrumbs do not see it. A tool that hooks into
Guzzle or cURL itself still can.

## Not covered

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
