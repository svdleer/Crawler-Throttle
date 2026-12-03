<!DOCTYPE html>
<html lang="nl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Verificatie</title>
    <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: #f5f5f5;
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 100vh;
            padding: 20px;
        }
        .container {
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
            padding: 40px;
            max-width: 500px;
            width: 100%;
        }
        h1 {
            font-size: 24px;
            margin-bottom: 20px;
            color: #333;
        }
        p {
            color: #666;
            line-height: 1.6;
            margin-bottom: 30px;
        }
        .turnstile-wrapper {
            margin-bottom: 30px;
            display: flex;
            justify-content: center;
        }
        .cf-turnstile {
            transform: scale(1);
            transform-origin: 0 0;
        }
        .pow-container {
            margin-bottom: 30px;
        }
        .pow-status {
            font-size: 14px;
            color: #666;
            padding: 10px;
            background: #f9f9f9;
            border-radius: 4px;
            font-family: monospace;
        }
        .pow-status.computing {
            color: #2563eb;
        }
        .pow-status.done {
            color: #16a34a;
        }
        button {
            width: 100%;
            padding: 12px;
            background: #2563eb;
            color: white;
            border: none;
            border-radius: 4px;
            font-size: 16px;
            cursor: pointer;
            transition: background 0.2s;
        }
        button:hover {
            background: #1d4ed8;
        }
        button:disabled {
            background: #ccc;
            cursor: not-allowed;
        }
        .error {
            color: #dc2626;
            margin-top: 10px;
            font-size: 14px;
        }
        .honeypot {
            position: absolute;
            left: -9999px;
            top: -9999px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Veiligheidscontrole</h1>
        <p>Je browser wordt geverifieerd. Dit duurt enkele seconden.</p>
        
        <form id="challengeForm" method="POST" action="{{ url(config('scraper_challenge.url_path') . '/verify') }}">
            @csrf
            
            <div class="turnstile-wrapper">
                <div class="cf-turnstile" data-sitekey="{{ $sitekey }}" data-theme="light"></div>
            </div>
            
            <div class="pow-container">
                <div class="pow-status" id="powStatus">Turnstile wordt geladen...</div>
            </div>
            
            <input type="hidden" id="powResult" name="pow" value="">
            <input type="hidden" id="turnstileToken" name="token" value="">
            
            <div class="honeypot">
                <input type="text" name="website" value="">
                <input type="text" name="email_confirm" value="">
            </div>
            
            <button type="submit" id="submitBtn" disabled>Doorgaan</button>
            <div id="error" class="error"></div>
        </form>
    </div>

    <script>
        const difficulty = {{ $difficulty }};
        const form = document.getElementById('challengeForm');
        const powStatus = document.getElementById('powStatus');
        const powResult = document.getElementById('powResult');
        const turnstileToken = document.getElementById('turnstileToken');
        const submitBtn = document.getElementById('submitBtn');
        const errorDiv = document.getElementById('error');

        // Check for honeypot fields (bot detection)
        const honeypot = document.querySelector('.honeypot input[name="website"]');
        if (honeypot && honeypot.value) {
            console.log('Honeypot triggered');
            fetch('/scraper-challenge/honeypot', {method: 'POST'}).catch(() => {});
            return;
        }

        // Browser checks
        function browserChecks() {
            const checks = {
                webdriver: navigator.webdriver || false,
                headless: !window.chrome && !window.opera,
                screen_zero: screen.width === 0 || screen.height === 0,
            };
            
            // Check UA consistency
            const ua = navigator.userAgent;
            const uaData = navigator.userAgentData?.brands || [];
            const chromeMatch = ua.includes('Chrome');
            const chromeInBrands = uaData.some(b => b.brand.includes('Chrome'));
            if (chromeMatch && !chromeInBrands) {
                checks.ua_mismatch = true;
            }
            
            return checks;
        }

        // Proof of work: vind een getal zodat SHA-256 ervan met nullen begint
        async function proofOfWork() {
            powStatus.textContent = 'Beveiligingscode berekenen...';
            powStatus.classList.add('computing');
            
            const prefix = Math.random().toString(36).substring(2, 15);
            let nonce = 0;
            
            while (true) {
                const input = prefix + nonce;
                const hash = await sha256(input);
                
                if (hash.startsWith('0'.repeat(5))) {
                    return hash;
                }
                
                nonce++;
                if (nonce % 10000 === 0) {
                    await new Promise(r => setTimeout(r, 0));
                }
            }
        }

        async function sha256(message) {
            const encoder = new TextEncoder();
            const data = encoder.encode(message);
            const hashBuffer = await crypto.subtle.digest('SHA-256', data);
            const hashArray = Array.from(new Uint8Array(hashBuffer));
            return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
        }

        // When Turnstile loads, run proof of work
        window.turnstileCallback = async function() {
            const response = turnstile.getResponse();
            if (response) {
                turnstileToken.value = response;
                
                // Run proof of work
                const pow = await proofOfWork();
                powResult.value = pow;
                powStatus.textContent = 'Veiligheidscontrole afgerond ✓';
                powStatus.classList.remove('computing');
                powStatus.classList.add('done');
                
                submitBtn.disabled = false;
            }
        };

        // On form submit, verify everything
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            
            if (!powResult.value || !turnstileToken.value) {
                errorDiv.textContent = 'Veiligheidscontrole onvolledig';
                return;
            }
            
            submitBtn.disabled = true;
            submitBtn.textContent = 'Verifiëren...';
            
            try {
                const resp = await fetch(form.action, {
                    method: 'POST',
                    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
                    body: new FormData(form),
                });
                const data = await resp.json();
                
                if (data.success) {
                    window.location.href = data.redirect;
                } else {
                    errorDiv.textContent = 'Veiligheidscontrole niet gelukt: ' + (data.error || 'onbekende fout');
                    submitBtn.disabled = false;
                    submitBtn.textContent = 'Doorgaan';
                }
            } catch (err) {
                errorDiv.textContent = 'Fout: ' + err.message;
                submitBtn.disabled = false;
                submitBtn.textContent = 'Doorgaan';
            }
        });
    </script>
</body>
</html>
