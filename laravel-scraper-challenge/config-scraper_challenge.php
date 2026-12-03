<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Challenge Mode
    |--------------------------------------------------------------------------
    | off (default): middleware only logs, no challenge page is shown.
    | report: same as off (deprecated, use off).
    | enforce: show challenge to flagged IPs; pass challenge_success cookie.
    |
    */
    'mode' => env('SCRAPER_CHALLENGE_MODE', 'off'),

    /*
    |--------------------------------------------------------------------------
    | Candidates File
    |--------------------------------------------------------------------------
    | Path to scraper-candidates.json written by the crawler-guard detector.
    | Default: storage/app/scraper-candidates.json
    |
    */
    'candidates_path' => env('SCRAPER_CANDIDATES_PATH', storage_path('app/scraper-candidates.json')),

    /*
    |--------------------------------------------------------------------------
    | Turnstile Credentials
    |--------------------------------------------------------------------------
    | Create a Turnstile widget in the Cloudflare dashboard (account level,
    | not zone). Set to mode "Managed". Max 10 domains per widget.
    | Copy the site_key and secret here.
    |
    */
    'turnstile' => [
        'site_key' => env('TURNSTILE_SITE_KEY', ''),
        'secret_key' => env('TURNSTILE_SECRET_KEY', ''),
        'api_endpoint' => 'https://challenges.cloudflare.com/turnstile/v0/siteverify',
    ],

    /*
    |--------------------------------------------------------------------------
    | Challenge Page Settings
    |--------------------------------------------------------------------------
    | url_path: the path to the challenge page, e.g. /scraper-challenge.
    | cookie_name: session cookie that marks a passed challenge.
    | cookie_lifetime_minutes: how long a passed challenge is valid (per IP/UA).
    | page_budget: max consecutive pages a passed challenge allows before re-challenging.
    | proof_of_work_difficulty: SHA-256 iterations (higher = slower for attacker).
    |
    */
    'url_path' => '/scraper-challenge',
    'cookie_name' => 'challenge_success',
    'cookie_lifetime_minutes' => 10,
    'page_budget' => 20,
    'proof_of_work_difficulty' => 100000,

    /*
    |--------------------------------------------------------------------------
    | Logging
    |--------------------------------------------------------------------------
    | log_channel: where to write challenge events ('single' = one file).
    | log_path: file path for challenge logs.
    |
    */
    'log_channel' => 'single',
    'log_path' => storage_path('logs/scraper-challenge.log'),
];
