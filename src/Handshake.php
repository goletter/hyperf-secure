<?php

declare(strict_types=1);

namespace Goletter\Secure;

use Goletter\Secure\Exception\KeyRotatedException;
use Goletter\Secure\Exception\SecureChannelException;

/**
 * RSA 握手：下发公钥，解包前端提交的 reqKey / resKey，建立加密会话。
 */
class Handshake
{
    public function __construct(
        protected RsaKeyring $keyring,
        protected SessionStore $sessions,
    ) {
    }

    /**
     * @return array{key_id: string, public_key: string, wrap_alg: string, cipher: string}
     */
    public function challenge(): array
    {
        return [
            'key_id' => $this->keyring->keyId(),
            'public_key' => $this->keyring->publicKeyDer(),
            'wrap_alg' => 'RSA-OAEP-SHA1',
            'cipher' => 'AES-256-GCM',
        ];
    }

    public function exchange(string $keyId, string $wrappedReqKey, string $wrappedResKey): Session
    {
        if (! hash_equals($this->keyring->keyId(), $keyId)) {
            throw new KeyRotatedException('Public key rotated, handshake again');
        }

        try {
            $reqKey = $this->keyring->unwrap($wrappedReqKey);
            $resKey = $this->keyring->unwrap($wrappedResKey);
        } catch (SecureChannelException $exception) {
            throw new SecureChannelException('Key unwrap failed.', 0, $exception);
        }

        if (strlen($reqKey) !== Cipher::KEY_BYTES || strlen($resKey) !== Cipher::KEY_BYTES || hash_equals($reqKey, $resKey)) {
            throw new SecureChannelException('reqKey and resKey must be two distinct 32-byte keys');
        }

        return $this->sessions->create($reqKey, $resKey);
    }
}
