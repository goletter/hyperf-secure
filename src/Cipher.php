<?php

declare(strict_types=1);

namespace Goletter\Secure;

use Goletter\Secure\Exception\SecureChannelException;

/**
 * AES-256-GCM，密文格式与 WebCrypto 一致：ct = ciphertext || tag(16 字节)。
 */
final class Cipher
{
    public const KEY_BYTES = 32;

    public const IV_BYTES = 12;

    public const TAG_BYTES = 16;

    private const ALGO = 'aes-256-gcm';

    /**
     * @return array{iv: string, ct: string} Base64 编码
     */
    public static function encrypt(string $plaintext, string $key, string $aad): array
    {
        $iv = random_bytes(self::IV_BYTES);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, self::ALGO, $key, OPENSSL_RAW_DATA, $iv, $tag, $aad, self::TAG_BYTES);
        if ($ciphertext === false) {
            throw new SecureChannelException('Encrypt failed.');
        }

        return [
            'iv' => base64_encode($iv),
            'ct' => base64_encode($ciphertext . $tag),
        ];
    }

    public static function decrypt(string $ivBase64, string $ctBase64, string $key, string $aad): string
    {
        $iv = base64_decode($ivBase64, true);
        $raw = base64_decode($ctBase64, true);
        if ($iv === false || strlen($iv) !== self::IV_BYTES || $raw === false || strlen($raw) < self::TAG_BYTES) {
            throw new SecureChannelException('Malformed encrypted payload.');
        }

        $tag = substr($raw, -self::TAG_BYTES);
        $ciphertext = substr($raw, 0, -self::TAG_BYTES);
        $plaintext = openssl_decrypt($ciphertext, self::ALGO, $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
        if ($plaintext === false) {
            throw new SecureChannelException('Decrypt failed.');
        }

        return $plaintext;
    }
}
