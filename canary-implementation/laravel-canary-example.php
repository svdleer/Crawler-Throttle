<?php

namespace App\Services;

use Illuminate\Http\Request;
use Illuminate\Support\Str;

final class CanaryService
{
    public function eligible(Request $request): bool
    {
        // Nginx owns this value and overwrites any incoming client header.
        if ($request->server('HTTP_X_CRAWLER_GUARD_VERIFIED') === '1') {
            return false;
        }

        return !$request->user() && !$request->session()->has('crawler_guard_clearance');
    }

    public function htmlToken(string $host, string $pageId): string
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
