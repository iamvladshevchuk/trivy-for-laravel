<?php

declare(strict_types=1);

/*
|--------------------------------------------------------------------------
| Trivy for Laravel
|--------------------------------------------------------------------------
|
| "timeout" is in seconds and applies to each scan. "topic_id" is optional.
|
| A "rootfs" target is a folder: "/" for the container this app runs in, or
| read-only host mounts. "pkg_types", "skip_dirs" and "skip_files" are
| optional:
|
|     ['type' => 'rootfs', 'name' => 'App', 'path' => '/',
|         'skip_files' => ['/usr/local/bin/trivy']],
|     ['type' => 'rootfs', 'name' => 'Host', 'path' => '/host',
|         'pkg_types' => ['os']],
|
| An "image" target compares the image you run with the one you could move to:
|
|     ['type' => 'image', 'name' => 'Redis',
|         'image' => 'redis:8.2.1-alpine', 'candidate' => 'redis:8-alpine'],
|
| "programs" is optional too. It names programs that Trivy cannot check by
| itself: "php" for the path "/", and "redis", "mysql" and "chrome" for an
| image.
|
*/

return [
    'name' => env('TRIVY_REPORT_NAME', env('APP_NAME', 'Laravel').' security'),

    'binary' => env('TRIVY_REPORT_BINARY', '/usr/local/bin/trivy'),

    'cache_dir' => env('TRIVY_REPORT_CACHE_DIR', storage_path('app/trivy')),

    'timeout' => env('TRIVY_REPORT_TIMEOUT', 900),

    'telegram' => [
        'token' => env('TRIVY_REPORT_TELEGRAM_TOKEN'),
        'chat_id' => env('TRIVY_REPORT_TELEGRAM_CHAT_ID'),
        'topic_id' => env('TRIVY_REPORT_TELEGRAM_TOPIC_ID'),
    ],

    'targets' => [],
];
