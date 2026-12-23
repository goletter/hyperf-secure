<?php

declare(strict_types=1);

namespace Goletter\Secure;

use Goletter\Secure\Exception\SecureChannelException;
use Hyperf\Contract\ConfigInterface;
use OpenSSLAsymmetricKey;

/**
 * 握手用 RSA 密钥：对外提供 SPKI 公钥，解包前端用 RSA-OAEP(SHA-1) 包裹的 AES 密钥。
 *
 * PHP openssl 的 OAEP 固定使用 SHA-1，前端 importKey 须指定 hash: 'SHA-1'。
 */
class RsaKeyring
{
    private ?OpenSSLAsymmetricKey $privateKey = null;

    private ?string $publicKeyPem = null;

    public function __construct(protected ConfigInterface $config)
    {
    }

    /**
     * Base64 编码的 SPKI DER，可直接给 WebCrypto importKey('spki', ...)。
     */
    public function publicKeyDer(): string
    {
        return self::pemToDerBase64($this->publicKeyPem());
    }

    /**
     * 公钥指纹，前端提交包裹密钥时回传，用于识别密钥轮换。
     */
    public function keyId(): string
    {
        return self::keyIdFor($this->publicKeyPem());
    }

    public function unwrap(string $wrappedBase64): string
    {
        $wrapped = base64_decode($wrappedBase64, true);
        if ($wrapped === false || $wrapped === '') {
            throw new SecureChannelException('Malformed wrapped key.');
        }

        $plain = '';
        if (! openssl_private_decrypt($wrapped, $plain, $this->privateKey(), OPENSSL_PKCS1_OAEP_PADDING)) {
            throw new SecureChannelException('Key unwrap failed.');
        }

        return $plain;
    }

    public static function keyIdFor(string $publicKeyPem): string
    {
        return substr(hash('sha256', base64_decode(self::pemToDerBase64($publicKeyPem))), 0, 16);
    }

    protected function publicKeyPem(): string
    {
        if ($this->publicKeyPem === null) {
            $details = openssl_pkey_get_details($this->privateKey());
            if ($details === false || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
                throw new SecureChannelException('Secure channel key must be RSA.');
            }
            $this->publicKeyPem = (string) $details['key'];
        }

        return $this->publicKeyPem;
    }

    protected function privateKey(): OpenSSLAsymmetricKey
    {
        if ($this->privateKey !== null) {
            return $this->privateKey;
        }

        $pem = str_replace('\n', "\n", (string) $this->config->get('secure_channel.private_key', ''));
        if ($pem === '') {
            $path = (string) $this->config->get('secure_channel.private_key_path', BASE_PATH . '/cert/secure_channel.pem');
            if ($path === '' || ! is_file($path)) {
                throw new SecureChannelException(sprintf(
                    'Secure channel private key not found [%s]. Run: php bin/hyperf.php secure-channel:keygen',
                    $path
                ));
            }
            $pem = (string) file_get_contents($path);
        }

        $passphrase = $this->config->get('secure_channel.passphrase');
        $key = openssl_pkey_get_private($pem, is_string($passphrase) ? $passphrase : null);
        if ($key === false) {
            throw new SecureChannelException('Invalid secure channel private key.');
        }

        return $this->privateKey = $key;
    }

    protected static function pemToDerBase64(string $pem): string
    {
        return (string) preg_replace('/-----[^-]+-----|\s+/', '', $pem);
    }
}
