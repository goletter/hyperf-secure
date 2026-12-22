<?php

declare(strict_types=1);

namespace Goletter\Secure\Controller;

use Goletter\Resource\ApiResponse;
use Goletter\Resource\Resource;
use Goletter\Secure\Exception\KeyRotatedException;
use Goletter\Secure\Exception\RateLimitedException;
use Goletter\Secure\Exception\SecureChannelException;
use Goletter\Secure\ExchangeRateLimiter;
use Goletter\Secure\Handshake;
use Goletter\Secure\SessionStore;
use Hyperf\HttpServer\Contract\RequestInterface;
use Hyperf\Validation\Contract\ValidatorFactoryInterface;
use Hyperf\Validation\ValidationException;

/**
 * 加密通道握手：
 * - POST /api/channel/handshake     获取 RSA 公钥
 * - POST /api/channel/exchange      提交 RSA 包裹的 reqKey / resKey，换取 sid
 */
class ChannelController
{
    use ApiResponse;

    public function __construct(
        protected Handshake $handshake,
        protected SessionStore $sessions,
        protected ExchangeRateLimiter $rateLimiter,
        protected ValidatorFactoryInterface $validatorFactory,
    ) {
    }

    public function handshake(): Resource
    {
        return $this->success($this->handshake->challenge());
    }

    public function exchange(RequestInterface $request): Resource
    {
        try {
            $this->rateLimiter->hit($this->clientIp($request));
        } catch (RateLimitedException) {
            $this->fail(429, 'Too many exchange attempts');
        }

        $this->validate($request->all(), [
            'key_id' => 'required|string',
            'req_key' => 'required|string',
            'res_key' => 'required|string',
        ]);

        try {
            $session = $this->handshake->exchange(
                (string) $request->input('key_id'),
                (string) $request->input('req_key'),
                (string) $request->input('res_key'),
            );
        } catch (KeyRotatedException) {
            $this->fail(428, 'Public key rotated, handshake again');
        } catch (SecureChannelException $exception) {
            $this->fail(400, $exception->getMessage());
        }

        return $this->success([
            'sid' => $session->sid,
            'expires_at' => $session->expiresAt,
            'ttl' => $this->sessions->ttl(),
        ]);
    }

    /**
     * @param array<string, mixed> $data
     * @param array<string, mixed> $rules
     */
    protected function validate(array $data, array $rules): void
    {
        $validator = $this->validatorFactory->make($data, $rules);
        if ($validator->fails()) {
            throw new ValidationException($validator);
        }
    }

    protected function clientIp(RequestInterface $request): string
    {
        $remote = (string) ($request->getServerParams()['remote_addr'] ?? '');

        return $remote !== '' ? $remote : '0.0.0.0';
    }
}
