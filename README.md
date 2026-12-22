# Trivy for Laravel

`php artisan trivy:report` scans your app's container, the images it runs with and its host for high and critical
vulnerabilities with [Trivy](https://trivy.dev), and sends one brief Telegram message:

```
❌ Shop security: 170 fixable, 48 waiting
MySQL: 163 fixable, 39 waiting
Redis: 7 fixable, 9 waiting
Host: scan failed
```

| | Meaning |
|---|---|
| ❌ | You can fix something now: update a package, or move to the candidate image. |
| ❔ | Nothing to fix was found, but a scan is incomplete, so this is not a clean result. |
| ⚠️ | There are vulnerabilities, but no fix you can apply yet. |
| ✅ | Nothing found. |

The first state that applies wins. In a `rootfs` target a finding is fixable when a fixed version exists, unless it is
inside a compiled Go or Rust binary. In an `image` target it is fixable when the candidate image has fewer of it.

A scan is incomplete when Trivy fails or times out, when it finds no system packages (no packages at all for
`'pkg_types' => ['library']`), or when the operating system is past its end of life. Its findings are not counted. The
reason goes to Laravel's exception handler, and the command exits with 1, as it does when the message cannot be sent.

## Install

```json
"repositories": [
    {"type": "vcs", "url": "https://github.com/iamvladshevchuk/trivy-for-laravel"}
]
```

```sh
composer require iamvladshevchuk/trivy-for-laravel:^0.1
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
TRIVY_REPORT_NAME="Shop security"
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
  Docker socket is not needed.
- For the host, mount only what Trivy reads, read-only: `/etc/os-release` at `/host/etc/os-release` and
  `/var/lib/dpkg` at `/host/var/lib/dpkg`. A Debian host also needs `/etc/debian_version`.

**Telegram ids.** Create a bot with [@BotFather](https://t.me/BotFather), add it to the group, send `/start@your_bot`
in the topic, and open `https://api.telegram.org/bot<token>/getUpdates`. `message.chat.id` is the chat id, and
`message.message_thread_id` is the topic id. Leave the topic id empty for a chat without topics.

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
  findings that is 0.7 MB instead of 54 MB, and PHP peaks below 40 MB.
- About 2 GB of temporary space (`TMPDIR`) on a cold run.
- The cache on a disk volume, so that it survives a deploy and does not fill the memory.
- Outgoing access to the image registries and to `api.telegram.org`.

## Security

Trivy runs without your app's environment: it gets only `PATH`, `HOME`, `TMPDIR` and the proxy variables. It ignores any
`trivy.yaml` and `.trivyignore`, so neither can hide a finding.

The bot token never appears in the output or in exceptions. It is part of the Telegram URL, so the message is sent with a
separate HTTP client that fires no Laravel events: Telescope and Sentry breadcrumbs do not see it. A tool that hooks into
Guzzle or cURL itself still can.

## Not covered

- Distributions without a stable release. Debian sid, for example, shows no findings, so it always looks clean.
- npm packages, when `node_modules` is not in the image. The same goes for anything else that is built elsewhere.
- Vulnerabilities below high severity, secrets and misconfigurations.

## License

MIT
