<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;

/**
 * Report-only middleware: logs when a request comes from an IP that the
 * crawler-guard scraper detector has flagged. It never changes the response.
 *
 * Mode (env SCRAPER_CHALLENGE_MODE): off (default) | report.
 * Candidate file (env SCRAPER_CANDIDATES_PATH): JSON written by
 * scraper_detector.py, default storage/app/scraper-candidates.json.
 * The file must be readable by the PHP-FPM user and inside open_basedir.
 *
 * Failures are swallowed on purpose: this must never break a page.
 */
class ScraperCandidateReport
{
    /** @var array<string,array<string,mixed>>|null */
    private static ?array $candidates = null;
    private static int $loadedMtime = 0;

    public function handle(Request $request, Closure $next)
    {
        try {
            if (env('SCRAPER_CHALLENGE_MODE', 'off') === 'report' && $request->isMethod('GET')) {
                $candidate = $this->lookup((string) $request->ip());
                if ($candidate !== null) {
                    $this->log($request, $candidate);
                }
            }
        } catch (\Throwable $e) {
            // never break the request
        }

        return $next($request);
    }

    private function lookup(string $ip): ?array
    {
        $path = env('SCRAPER_CANDIDATES_PATH', storage_path('app/scraper-candidates.json'));
        $mtime = @filemtime($path);
        if ($mtime === false) {
            return null;
        }
        // Per-worker cache, refreshed when the file changes. A stat() per request is cheap.
        if (self::$candidates === null || $mtime !== self::$loadedMtime) {
            $data = json_decode((string) @file_get_contents($path), true);
            $map = [];
            foreach (($data['candidates'] ?? []) as $c) {
                if (isset($c['ip'])) {
                    $map[$c['ip']] = $c;
                }
            }
            self::$candidates = $map;
            self::$loadedMtime = $mtime;
        }

        return self::$candidates[$ip] ?? null;
    }

    private function log(Request $request, array $candidate): void
    {
        Log::build([
            'driver' => 'single',
            'path' => storage_path('logs/scraper-challenge.log'),
        ])->info('would_challenge', [
            'ip' => $request->ip(),
            'host' => $request->getHost(),
            'path' => $request->path(),
            'score' => $candidate['score'] ?? null,
            'detector_requests' => $candidate['requests'] ?? null,
        ]);
    }
}
