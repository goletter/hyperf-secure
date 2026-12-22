<?php

declare(strict_types=1);

namespace Goletter\Secure\Middleware;

use Goletter\Secure\Session;
use Goletter\Secure\SessionStore;
use Hyperf\Contract\ConfigInterface;
use Hyperf\HttpServer\Contract\ResponseInterface as HttpResponse;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * 鉴权通过后，把加密通道会话首次绑定为 "{门户}:{用户}"；之后换用户/门户一律 403。
 *
 * 须放在鉴权中间件之后（依赖其写入的用户 ID 属性，见 secure_channel.portals）。
 */
class SecureChannelBindMiddleware implements MiddlewareInterface
{
    public function __construct(
        protected ConfigInterface $config,
        protected SessionStore $sessions,
        protected HttpResponse $response,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $session = $request->getAttribute(SecureChannelMiddleware::ATTRIBUTE);
        if (! $session instanceof Session) {
            return $handler->handle($request);
        }

        $binding = $this->resolveBinding($request);
        if ($binding === null) {
            return $handler->handle($request);
        }

        $bound = $this->sessions->bind($session, $binding);
        if ($bound === null) {
            return $this->response->json([
                'code' => 428,
                'message' => 'Secure channel session expired, handshake again',
            ])->withStatus(428);
        }

        if (! hash_equals($bound, $binding)) {
            return $this->response->json([
                'code' => 403,
                'message' => 'Secure channel session is bound to another user',
            ])->withStatus(403);
        }

        return $handler->handle($request);
    }

    protected function resolveBinding(ServerRequestInterface $request): ?string
    {
        $path = $request->getUri()->getPath();

        foreach ((array) $this->config->get('secure_channel.portals', []) as $portal => $rule) {
            $prefix = rtrim((string) ($rule['prefix'] ?? ''), '/');
            if ($prefix === '' || ($path !== $prefix && ! str_starts_with($path, $prefix . '/'))) {
                continue;
            }

            $userId = $request->getAttribute((string) ($rule['user_attribute'] ?? ''));
            if ($userId === null || $userId === '') {
                return null;
            }

            return $portal . ':' . $userId;
        }

        return null;
    }
}
