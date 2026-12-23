<?php

declare(strict_types=1);

namespace Goletter\Secure\Command;

use Goletter\Secure\RsaKeyring;
use Hyperf\Command\Command as HyperfCommand;
use Hyperf\Contract\ConfigInterface;
use Symfony\Component\Console\Input\InputOption;

class SecureChannelKeygenCommand extends HyperfCommand
{
    public function __construct(protected ConfigInterface $config)
    {
        parent::__construct('secure-channel:keygen');
    }

    public function configure(): void
    {
        parent::configure();
        $this->setDescription('生成加密通道握手用的 RSA 私钥');
        $this->addOption('bits', null, InputOption::VALUE_REQUIRED, 'RSA 位数', '2048');
        $this->addOption('force', 'f', InputOption::VALUE_NONE, '覆盖已有私钥（已建立的会话不受影响，未完成的握手需重来）');
    }

    public function handle(): int
    {
        $path = (string) $this->config->get('secure_channel.private_key_path', BASE_PATH . '/cert/secure_channel.pem');
        if ($path === '') {
            $this->error('secure_channel.private_key_path is empty.');

            return 1;
        }

        if (is_file($path) && ! $this->input->getOption('force')) {
            $this->error("Private key already exists: {$path} (use --force to overwrite)");

            return 1;
        }

        $bits = max(2048, (int) $this->input->getOption('bits'));
        $key = openssl_pkey_new([
            'private_key_bits' => $bits,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($key === false || ! openssl_pkey_export($key, $pem)) {
            $this->error('Generate RSA key failed: ' . openssl_error_string());

            return 1;
        }

        $dir = dirname($path);
        if (! is_dir($dir) && ! mkdir($dir, 0700, true) && ! is_dir($dir)) {
            $this->error("Cannot create directory: {$dir}");

            return 1;
        }

        file_put_contents($path, $pem);
        chmod($path, 0600);

        $details = openssl_pkey_get_details($key);
        $this->info("RSA-{$bits} private key written to {$path}");
        $this->info('key_id: ' . RsaKeyring::keyIdFor((string) $details['key']));

        return 0;
    }
}
