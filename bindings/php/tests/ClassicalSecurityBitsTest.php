<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * T-334(a): each curve-based module's classical security level equals the shared vector
 * (crates/dstu-core/tests/vectors/classical_security_bits.json) under the exact constant names
 * (ext-php-rs's default rename splits digits, so defined() is checked first), and the m=163
 * dstu_core_sign_* functions raise E_DEPRECATED while the m=257/box ones never do. Mirrors
 * bindings/python/tests/test_classical_security_bits.py.
 */
final class ClassicalSecurityBitsTest extends TestCase
{
    private const NAMES = [
        'sign' => 'DSTU_CORE_SIGN_CLASSICAL_SECURITY_BITS',
        'sign257' => 'DSTU_CORE_SIGN257_CLASSICAL_SECURITY_BITS',
        'sign431' => 'DSTU_CORE_SIGN431_CLASSICAL_SECURITY_BITS',
        'box' => 'DSTU_CORE_BOX_CLASSICAL_SECURITY_BITS',
        'box384' => 'DSTU_CORE_BOX384_CLASSICAL_SECURITY_BITS',
        'box512' => 'DSTU_CORE_BOX512_CLASSICAL_SECURITY_BITS',
    ];

    /** @var list<string> */
    private array $deprecations = [];

    /** @return array<string, int> */
    private function vector(): array
    {
        $path = __DIR__ . '/../../../crates/dstu-core/tests/vectors/classical_security_bits.json';
        return json_decode(file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);
    }

    /** Runs $call with E_DEPRECATED captured into $this->deprecations; other errors pass through. */
    private function captureDeprecations(callable $call): mixed
    {
        $this->deprecations = [];
        set_error_handler(function (int $errno, string $message): bool {
            $this->deprecations[] = $message;
            return true;
        }, E_DEPRECATED);
        try {
            return $call();
        } finally {
            restore_error_handler();
        }
    }

    public function testConstantsMatchTheSharedVectorUnderTheirExactNames(): void
    {
        $vector = $this->vector();
        foreach (self::NAMES as $key => $name) {
            $this->assertTrue(defined($name), $name);
            $this->assertSame($vector[$key], constant($name), $name);
        }
    }

    public function testAnApplicationCanEnforceAMinimum(): void
    {
        $this->assertLessThan(128, DSTU_CORE_SIGN_CLASSICAL_SECURITY_BITS);
        $this->assertGreaterThanOrEqual(128, DSTU_CORE_SIGN257_CLASSICAL_SECURITY_BITS);
        $this->assertGreaterThanOrEqual(192, DSTU_CORE_SIGN431_CLASSICAL_SECURITY_BITS);
    }

    public function testEveryM163FunctionIsDeprecatedAndStillWorks(): void
    {
        $signingKey = $this->captureDeprecations(fn() => dstu_core_sign_keygen());
        $this->assertCount(1, $this->deprecations);
        $this->assertStringContainsString('m=163', $this->deprecations[0]);
        $this->assertStringContainsString('sign257', $this->deprecations[0]);

        $verifyingKey = $this->captureDeprecations(fn() => dstu_core_sign_verifying_key($signingKey));
        $this->assertCount(1, $this->deprecations);
        $signature = $this->captureDeprecations(fn() => dstu_core_sign_message($signingKey, 'legacy'));
        $this->assertCount(1, $this->deprecations);
        $ok = $this->captureDeprecations(fn() => dstu_core_sign_verify($verifyingKey, 'legacy', $signature));
        $this->assertCount(1, $this->deprecations);
        $this->assertTrue($ok);
    }

    public function testARejectedM163KeyKeepsItsOwnError(): void
    {
        try {
            $this->captureDeprecations(fn() => dstu_core_sign_verifying_key(str_repeat("\x00", 21)));
            $this->fail('expected a ValueError');
        } catch (ValueError $e) {
            $this->assertStringContainsString('invalid signing key', $e->getMessage());
        }
        $this->assertCount(1, $this->deprecations);
    }

    /**
     * Frameworks often turn E_DEPRECATED into an ErrorException. The native function then returns
     * (or throws its own error) with that exception already pending; PHP must surface a catchable
     * Throwable, never crash or return a value as if nothing happened.
     */
    public function testAThrowingErrorHandlerGivesACleanException(): void
    {
        set_error_handler(static function (int $errno, string $message): never {
            throw new ErrorException($message, 0, $errno);
        }, E_DEPRECATED);
        try {
            foreach ([
                fn() => dstu_core_sign_keygen(),
                fn() => dstu_core_sign_verifying_key(str_repeat("\x00", 21)),
            ] as $call) {
                $chain = [];
                try {
                    $call();
                    $this->fail('expected the handler\'s exception');
                } catch (Throwable $e) {
                    for ($t = $e; $t !== null; $t = $t->getPrevious()) {
                        $chain[] = $t::class;
                    }
                }
                // Only the handler's exception: the native body never ran, so no ValueError either.
                $this->assertSame([ErrorException::class], $chain);
            }
        } finally {
            restore_error_handler();
        }
    }

    public function testM257AndBoxUsersSeeNoDeprecation(): void
    {
        $this->captureDeprecations(function (): void {
            $signingKey = dstu_core_sign257_keygen();
            $signature = dstu_core_sign257_message($signingKey, 'current');
            dstu_core_sign257_verify(dstu_core_sign257_verifying_key($signingKey), 'current', $signature);
            $secret = dstu_core_box_keygen();
            dstu_core_box_open($secret, dstu_core_box_seal(dstu_core_box_public_key($secret), 'current'));
        });
        $this->assertSame([], $this->deprecations);
    }
}
