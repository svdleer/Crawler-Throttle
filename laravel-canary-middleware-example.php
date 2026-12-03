<?php

namespace App\Http\Middleware;

use App\Services\CanaryService;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class AddCanaryToUntrustedPages
{
    public function __construct(private CanaryService $canaries) {}

    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);

        if (!$this->canaries->eligible($request)) {
            return $response;
        }
        if (!str_contains((string) $response->headers->get('Content-Type'), 'text/html')) {
            return $response;
        }
        if ($response->getStatusCode() !== 200) {
            return $response;
        }

        $token = $this->canaries->htmlToken(
            $request->getHost(),
            (string) ($request->route('id') ?? $request->path())
        );
        $url = '/__canary/' . rawurlencode($token) . '/image.webp';
        $html = (string) $response->getContent();
        $marker = '</body>';
        $tag = '<img src="' . e($url) . '" width="1" height="1" alt="" aria-hidden="true" style="position:absolute;left:-10000px;width:1px;height:1px" loading="eager">';
        if (str_contains($html, $marker)) {
            $html = str_replace($marker, $tag . $marker, $html);
            $response->setContent($html);
        }
        return $response;
    }
}
