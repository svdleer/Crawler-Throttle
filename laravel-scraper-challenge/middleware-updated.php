<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Session;

/**
 * Scraper challenge middleware. 
 * 
 * In 'off' mode: logs flagged IPs only.
 * In 'enforce' mode: redirects flagged IPs to the challenge page.
 * 
 * Normal visitors (not in scraper-candidates.json) pass through unchanged.
 */
class ScraperCandidateReport
{
    private static ?array $candidates = null;
    private static int $loadedMtime = 0;

    public function handle(Request $request, Closure $next)
    {
        try {
            if ($request->isMethod('GET')) {
                $ip = (string) $request->ip();
                $candidate = $this->lookup($ip);
                
                if ($candidate !== null) {
                    $config = config('scraper_challenge');
                    
                    // Log the detection
                    $this->log($request, $candidate);
                    
                    // In enforce mode, show challenge
                    if ($config['mode'] === 'enforce') {
                        // Check if they already passed the challenge
                        if (!$this->hasChallengePass($request)) {
                            Session::put('challenge_redirect_to', $request->fullUrl());
                            return redirect($config['url_path']);
                        } else {
                            // Increment their page counter
                            $this->incrementPageBudget($request);
                            if ($this->pagesBudgetExhausted($request, $config)) {
                                Session::put('challenge_redirect_to', $request->fullUrl());
                                return redirect($config['url_path']);
                            }
                        }
                    }
                }
            }
        } catch (\Throwable $e) {
            // Never break the request
        }

        return $next($request);
    }

    private function lookup(string $ip): ?array
    {
        $path = config('scraper_challenge.candidates_path');
        $mtime = @filemtime($path);
        if ($mtime === false) {
            return null;
        }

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

    private function hasChallengePass(Request $request): bool
    {
        return $request->hasCookie(config('scraper_challenge.cookie_name'));
    }

    private function incrementPageBudget(Request $request): void
    {
        $key = 'challenge_budget_' . $request->ip();
        $current = session($key, 0);
        session([$key => $current + 1]);
    }

    private function pagesBudgetExhausted(Request $request, $config): bool
    {
        $key = 'challenge_budget_' . $request->ip();
        $pages = session($key, 0);
        return $pages >= $config['page_budget'];
    }

    private function log(Request $request, array $candidate): void
    {
        Log::build([
            'driver' => config('scraper_challenge.log_channel'),
            'path' => config('scraper_challenge.log_path'),
        ])->info('scraper_detected', [
            'ip' => $request->ip(),
            'mode' => config('scraper_challenge.mode'),
            'host' => $request->getHost(),
            'path' => $request->path(),
            'score' => $candidate['score'] ?? null,
            'requests' => $candidate['requests'] ?? null,
        ]);
    }
}
