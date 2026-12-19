<?php
/**
 * WSLVault Secret Lifecycle Example — PHP 8.0+
 *
 * Shows the full flow:
 *   0. Exchange an API key for a short-lived JWT via /v1/auth/api-key
 *   1. Write a secret (base64-encoded payload)
 *   2. Read the secret back and decode it
 *   3. List secrets
 *   4. Read a specific version
 *   5. Soft-delete a version
 *
 * The tenant, principal and policies all come from the signed token; services
 * ignore X-Tenant-Id / X-Policies headers.
 *
 * Usage:
 *   VAULT_ADDR=http://localhost:8081 \
 *   VAULT_IDENTITY_ADDR=http://localhost:18082 \
 *   VAULT_API_KEY=wslv_... \
 *   php wslvault_example.php
 *
 * Prerequisites: PHP extension ext-curl (standard in most PHP builds)
 */

declare(strict_types=1);

const SECRET_PATH = 'demo/php/smtp-credentials';

/** Return an env variable or a default value. */
function envOrDefault(string $name, string $default): string
{
    $val = getenv($name);
    return ($val !== false && $val !== '') ? $val : $default;
}

$vaultAddr   = envOrDefault('VAULT_ADDR', 'http://localhost:8081');
$identityAddr = envOrDefault('VAULT_IDENTITY_ADDR', 'http://localhost:18082');
$apiKey       = envOrDefault('VAULT_API_KEY', '');

/**
 * Send an HTTP request to WSLVault and return the decoded JSON body.
 *
 * @param  string                   $method HTTP method (GET, POST, …)
 * @param  string                   $url    Full URL
 * @param  array<string,mixed>|null $body   Payload to JSON-encode, or null for no body
 * @param  string|null              $token  Bearer JWT; null only for the login call
 * @return array<string,mixed>
 */
function vaultRequest(string $method, string $url, ?array $body, ?string $token): array
{
    $ch = curl_init($url);
    if ($ch === false) {
        throw new RuntimeException("curl_init failed for {$url}");
    }

    $headers = ['Content-Type: application/json'];
    if ($token !== null) {
        $headers[] = "Authorization: Bearer {$token}";
    }

    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_HTTPHEADER     => $headers,
        CURLOPT_FAILONERROR    => false,
    ]);

    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body, JSON_THROW_ON_ERROR));
    }

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlError = curl_error($ch);
    curl_close($ch);

    if ($response === false) {
        throw new RuntimeException("curl error: {$curlError}");
    }

    if ($httpCode < 200 || $httpCode >= 300) {
        throw new RuntimeException("{$method} {$url} failed: HTTP {$httpCode} — {$response}");
    }

    if ($response === '') {
        return [];
    }

    return json_decode($response, true, 512, JSON_THROW_ON_ERROR);
}

/** Exchange a raw API key for a short-lived JWT. */
function exchangeApiKey(string $identityAddr, string $apiKey): string
{
    $resp = vaultRequest('POST', "{$identityAddr}/v1/auth/api-key", ['api_key' => $apiKey], null);
    if (empty($resp['token'])) {
        // Keys with MFA enabled answer with a challenge instead of a token.
        throw new RuntimeException('API key login returned no token (MFA required?)');
    }
    return $resp['token'];
}

try {
    if ($apiKey === '') {
        throw new RuntimeException('set VAULT_API_KEY to a wslv_... API key');
    }

    // ── 0. Log in ──────────────────────────────────────────────────────────────
    echo "==> 0. Exchanging API key for JWT...\n";
    $token = exchangeApiKey($identityAddr, $apiKey);

    // ── 1. Write a secret ──────────────────────────────────────────────────────
    echo "==> 1. Writing secret to '" . SECRET_PATH . "'...\n";
    $payload = json_encode([
        'smtp_host'     => 'smtp.example.com',
        'smtp_user'     => 'noreply@example.com',
        'smtp_password' => 'mail-p@ssw0rd',
    ], JSON_THROW_ON_ERROR);
    $data = base64_encode($payload);

    $writeResp = vaultRequest(
        'POST',
        "{$vaultAddr}/v1/secret/data/" . SECRET_PATH,
        ['data' => $data],
        $token
    );
    echo "    secret_id={$writeResp['secret_id']}  version={$writeResp['version']}\n";
    $version = $writeResp['version'];

    // ── 2. Read the secret back ────────────────────────────────────────────────
    echo "\n==> 2. Reading secret from '" . SECRET_PATH . "'...\n";
    $readResp = vaultRequest(
        'GET',
        "{$vaultAddr}/v1/secret/data/" . SECRET_PATH,
        null,
        $token
    );
    $decoded = base64_decode($readResp['data']);
    echo "    Decoded: {$decoded}\n";

    // ── 3. List secrets ────────────────────────────────────────────────────────
    echo "\n==> 3. Listing secrets...\n";
    $listResp = vaultRequest(
        'GET',
        "{$vaultAddr}/v1/secret/list",
        null,
        $token
    );
    echo '    Secrets: ' . json_encode($listResp, JSON_PRETTY_PRINT) . "\n";

    // ── 4. Read a specific version ─────────────────────────────────────────────
    echo "\n==> 4. Reading version {$version} explicitly...\n";
    $verResp = vaultRequest(
        'GET',
        "{$vaultAddr}/v1/secret/data/" . SECRET_PATH . "?version={$version}",
        null,
        $token
    );
    echo "    version={$verResp['version']}  created_at={$verResp['created_at']}\n";

    // ── 5. Soft-delete the version ─────────────────────────────────────────────
    echo "\n==> 5. Soft-deleting version {$version}...\n";
    vaultRequest(
        'POST',
        "{$vaultAddr}/v1/secret/delete/" . SECRET_PATH,
        ['versions' => [$version]],
        $token
    );
    echo "    Deleted (soft — no longer readable; kept until destroyed).\n";

    echo "\nDone! All WSLVault operations completed successfully.\n";

} catch (Throwable $e) {
    fwrite(STDERR, "ERROR: {$e->getMessage()}\n");
    exit(1);
}
