<?php

declare(strict_types=1);

namespace Goletter\Secure\Middleware;

use Goletter\Secure\Cipher;
use Goletter\Secure\Exception\SecureChannelException;
use Goletter\Secure\Session;
use Goletter\Secure\SessionStore;
use Hyperf\Context\RequestContext;
use Hyperf\Contract\ConfigInterface;
use Hyperf\HttpMessage\Stream\SwooleStream;
use Hyperf\HttpServer\Contract\RequestInterface as HyperfRequest;
use Hyperf\HttpServer\Contract\ResponseInterface as HttpResponse;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function Hyperf\Support\make;

/**
 * 加密通道：按 X-SC-Session-Id 用 reqKey 解密请求体，用 resKey 加密响应 data。
 *
 * 请求体：{"iv": base64(12B), "ct": base64(ciphertext||tag)}，AAD = sid
 * 响应：  {"code", "message", ..., "encrypted": true, "data": {"iv", "ct"}}，AAD = sid
 *
 * 须放在 CorsMiddleware 之后、RequestDecryptMiddleware / ResponseFormatMiddleware 之前。
 */
class SecureChannelMiddleware implements MiddlewareInterface
{
    public const HEADER = 'X-SC-Session-Id';

    public const ATTRIBUTE = 'secure_channel.session';

    private const BODY_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

    public function __construct(
        protected ConfigInterface $config,
        protected SessionStore $sessions,
        protected HttpResponse $response,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (! $this->config->get('secure_channel.enabled', true)) {
            return $handler->handle($request);
        }

        $path = $request->getUri()->getPath();
        if ($this->matchesPrefix($path, $this->config->get('secure_channel.except', []))) {
            return $handler->handle($request);
        }

        $sid = trim($request->getHeaderLine(self::HEADER));
        if ($sid === '') {
            if ($this->isRequired($path)) {
                return $this->error(428, 'Secure channel required');
            }

            return $handler->handle($request);
        }

        $session = $this->sessions->find($sid);
        if ($session === null) {
            return $this->error(428, 'Secure channel session expired, handshake again');
        }

        try {
            $request = $this->decryptRequest($request, $session);
        } catch (SecureChannelException $e) {
            return $this->error(400, $e->getMessage());
        }

        $request = $request->withAttribute(self::ATTRIBUTE, $session);
        RequestContext::set($request);
        make(HyperfRequest::class)->clearStoredParsedData();

        return $this->encryptResponse($handler->handle($request), $session);
    }

    protected function decryptRequest(ServerRequestInterface $request, Session $session): ServerRequestInterface
    {
        if (! in_array($request->getMethod(), self::BODY_METHODS, true)) {
            return $request;
        }

        if (str_contains(strtolower($request->getHeaderLine('Content-Type')), 'multipart/form-data')) {
            return $request;
        }

        $body = (string) $request->getBody();
        if (trim($body) === '') {
            return $request;
        }

        $payload = json_decode($body, true);
        if (! is_array($payload) || ! is_string($payload['iv'] ?? null) || ! is_string($payload['ct'] ?? null)) {
            throw new SecureChannelException('Encrypted payload required.');
        }

        $decrypted = json_decode(Cipher::decrypt($payload['iv'], $payload['ct'], $session->reqKey, $session->sid), true);
        if (! is_array($decrypted)) {
            throw new SecureChannelException('Decrypted request body must be JSON object.');
        }

        return $request
            ->withHeader('Content-Type', 'application/json')
            ->withBody(new SwooleStream(json_encode($decrypted, JSON_UNESCAPED_UNICODE)))
            ->withParsedBody($decrypted);
    }

    protected function encryptResponse(ResponseInterface $response, Session $session): ResponseInterface
    {
        if (stripos($response->getHeaderLine('Content-Disposition'), 'attachment') !== false) {
            return $response;
        }

        $contentType = $response->getHeaderLine('Content-Type');
        if ($contentType !== '' && stripos($contentType, 'application/json') === false) {
            return $response;
        }

        $payload = json_decode((string) $response->getBody(), true);
        if (! is_array($payload) || ! array_key_exists('data', $payload)) {
            return $response;
        }

        $payload['data'] = Cipher::encrypt(
            json_encode($payload['data'], JSON_UNESCAPED_UNICODE),
            $session->resKey,
            $session->sid
        );
        $payload['encrypted'] = true;

        return $response->withBody(new SwooleStream(json_encode($payload, JSON_UNESCAPED_UNICODE)));
    }

    protected function isRequired(string $path): bool
    {
        return $this->matchesPrefix($path, $this->config->get('secure_channel.required', []));
    }

    protected function matchesPrefix(string $path, mixed $prefixes): bool
    {
        foreach ((array) $prefixes as $prefix) {
            $prefix = rtrim((string) $prefix, '/');
            if ($prefix !== '' && ($path === $prefix || str_starts_with($path, $prefix . '/'))) {
                return true;
            }
        }

        return false;
    }

    protected function error(int $status, string $message): ResponseInterface
    {
        return $this->response->json([
            'code' => $status,
            'message' => $message,
        ])->withStatus($status);
    }
}
