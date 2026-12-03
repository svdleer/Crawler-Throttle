<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Cookie;

class ScraperChallengeController extends Controller
{
    public function show(Request $request)
    {
        $config = config('scraper_challenge');
        $ip = (string) $request->ip();
        
        // Log the challenge view
        Log::build(['driver' => 'single', 'path' => $config['log_path']])
            ->info('challenge_shown', ['ip' => $ip, 'path' => $request->path()]);
        
        return view('scraper-challenge', [
            'sitekey' => $config['turnstile']['site_key'],
            'ip' => $ip,
            'difficulty' => $config['proof_of_work_difficulty'],
        ]);
    }

    public function verify(Request $request)
    {
        $config = config('scraper_challenge');
        $token = $request->input('token');
        $powResult = $request->input('pow');
        
        if (!$token || !$powResult) {
            return response()->json(['success' => false, 'error' => 'missing_token'], 400);
        }

        // Verify Turnstile
        try {
            $response = $this->verifyTurnstile($token, $config['turnstile']);
            if (!$response['success']) {
                Log::build(['driver' => 'single', 'path' => $config['log_path']])
                    ->warning('challenge_failed_turnstile', ['ip' => $request->ip(), 'turnstile_error' => $response['error_codes'][0] ?? 'unknown']);
                return response()->json(['success' => false, 'error' => 'turnstile_failed'], 403);
            }
        } catch (\Exception $e) {
            Log::build(['driver' => 'single', 'path' => $config['log_path']])
                ->error('challenge_verify_error', ['error' => $e->getMessage()]);
            return response()->json(['success' => false, 'error' => 'verification_error'], 500);
        }

        // Verify proof-of-work (basic check: must be a valid SHA-256)
        if (!preg_match('/^[0-9a-f]{64}$/i', $powResult)) {
            return response()->json(['success' => false, 'error' => 'invalid_pow'], 400);
        }

        // On success: set a cookie and redirect to original path
        $cookie = cookie($config['cookie_name'], 'passed', $config['cookie_lifetime_minutes']);
        
        Log::build(['driver' => 'single', 'path' => $config['log_path']])
            ->info('challenge_passed', ['ip' => $request->ip()]);
        
        return response()->json(['success' => true, 'redirect' => session('challenge_redirect_to', '/')])
            ->cookie($cookie);
    }

    private function verifyTurnstile($token, $turnstileConfig)
    {
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => $turnstileConfig['api_endpoint'],
            CURLOPT_POST => 1,
            CURLOPT_POSTFIELDS => http_build_query([
                'secret' => $turnstileConfig['secret_key'],
                'response' => $token,
            ]),
            CURLOPT_RETURNTRANSFER => 1,
            CURLOPT_TIMEOUT => 10,
        ]);
        $result = curl_exec($ch);
        curl_close($ch);
        
        return json_decode($result, true) ?? ['success' => false, 'error_codes' => ['curl_error']];
    }
}
