<?php

namespace App\Services;

use Illuminate\Http\Request;
use Illuminate\Support\Str;
use RuntimeException;

final class CanaryService
{
    public function eligible(Request $request): bool
    {
        // This value must be set by Nginx after its trusted/verified-bot checks.
        // Never trust a client-supplied header directly.
        if ($request->server('HTTP_X_CRAWLER_GUARD_VERIFIED') === '1') {
            return false;
        }

        return !$request->user() && !$request->session()->has('crawler_guard_clearance');
    }

    public function htmlToken(string $host, string $pageId): ?string
    {
        $payload = base64_encode(json_encode([
            'id' => (string) Str::uuid(),
            'host' => $host,
            'page' => $pageId,
            'expires' => now()->addMinutes(30)->timestamp,
        ], JSON_UNESCAPED_SLASHES));
        $signature = hash_hmac('sha256', $payload, config('services.crawler_guard.canary_secret'));
        return rtrim(strtr($payload . '.' . $signature, '+/', '-_'), '=');
    }
}
