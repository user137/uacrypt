<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * T-335/D-276: this binding against the shared API spec (crates/dstu-core/tests/vectors/api/):
 * every operation and constant exists under its spec name, every old name still works but raises
 * a deprecation, and every behavior case gives the spec's outcome and error category
 * (docs/api-spec.md). Mirrors bindings/python/tests/test_api_spec.py.
 */
final class ApiSpecTest extends TestCase
{
    /** docs/api-spec.md: the class each error category throws in PHP. */
    private const CATEGORY = [
        'argument' => ValueError::class,
        'crypto' => DstuCoreException::class,
        'state' => ValueError::class,
    ];

    /** @var list<string> */
    private array $deprecations = [];

    /** @return array<string, mixed> */
    private static function load(string $name): array
    {
        $path = __DIR__ . '/../../../crates/dstu-core/tests/vectors/api/' . $name;
        return json_decode(file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);
    }

    /** @return array<string, string> operation id => this binding's name */
    private static function names(): array
    {
        $names = [];
        foreach (self::load('operations.json')['operations'] as $op) {
            $names[$op['id']] = $op['names']['php'];
        }
        return $names;
    }

    /** Runs $call with deprecations captured into $this->deprecations; other errors pass through. */
    private function captureDeprecations(callable $call): mixed
    {
        set_error_handler(function (int $errno, string $message): bool {
            $this->deprecations[] = $message;
            return true;
        }, E_DEPRECATED | E_USER_DEPRECATED);
        try {
            return $call();
        } finally {
            restore_error_handler();
        }
    }

    public function testEveryOperationExists(): void
    {
        foreach (self::names() as $id => $name) {
            if (!str_contains($name, '.')) {
                $this->assertTrue(function_exists($name), "$id: $name");
                continue;
            }
            [$class, $method] = explode('.', $name, 2);
            $this->assertTrue(class_exists($class), "$id: $class");
            $this->assertTrue(method_exists($class, $method), "$id: $name");
        }
    }

    public function testEveryConstantHasTheSpecValue(): void
    {
        foreach (self::load('operations.json')['constants'] as $c) {
            $name = $c['names']['php'];
            $this->assertTrue(defined($name), $name);
            $this->assertSame($c['value'], constant($name), $name);
        }
    }

    public function testEveryOldNameStillWorksAndIsDeprecated(): void
    {
        $aliases = self::load('operations.json')['deprecated_aliases']['php'];
        if ($aliases === []) {
            $this->markTestSkipped('no old name is listed now');
        }
        foreach ($aliases as $alias) {
            $old = $alias['old'];
            $this->deprecations = [];
            if (function_exists($old)) {
                $this->assertSame(
                    ($alias['new'])(''),
                    $this->captureDeprecations(fn() => $old('')),
                    $old,
                );
            } elseif (str_starts_with($old, 'DSTU_CORE_')) {
                $this->assertSame(
                    constant($alias['new']),
                    $this->captureDeprecations(fn() => constant($old)),
                    $old,
                );
            } else {
                $this->assertTrue($this->captureDeprecations(fn() => class_exists($old)), $old);
                $this->assertSame($alias['new'], (new ReflectionClass($old))->getName(), $old);
            }
            $this->assertNotEmpty($this->deprecations, "$old raises no deprecation");
        }
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function cases(): iterable
    {
        foreach (self::load('behavior.json')['cases'] as $case) {
            yield $case['name'] => [$case];
        }
    }

    /**
     * @param array<string, mixed> $spec
     * @param array<string, mixed> $saved
     */
    private static function arg(array $spec, array $saved): mixed
    {
        $kind = array_key_first($spec);
        $value = $spec[$kind];
        return match ($kind) {
            'hex' => hex2bin($value),
            'fill' => str_repeat(chr($value[0]), $value[1]),
            'ref' => $saved[$value],
            'flip' => (function () use ($spec, $saved, $value): string {
                $b = $saved[$value];
                $b[$spec['at']] = chr(ord($b[$spec['at']]) ^ 1);
                return $b;
            })(),
            'append' => $saved[$value] . hex2bin($spec['hex']),
            'int', 'text', 'utf8' => $value,
            'tag' => constant('DSTU_CORE_SECRETSTREAM_TAG_' . strtoupper($value)),
            default => throw new UnexpectedValueException("unknown argument kind $kind"),
        };
    }

    /**
     * @param array<string, mixed> $step
     * @param array<string, mixed> $saved
     * @param list<mixed> $args
     */
    private static function call(string $name, array $step, array $saved, array $args): mixed
    {
        if (!str_contains($name, '.')) {
            return $name(...$args);
        }
        [$class, $method] = explode('.', $name, 2);
        if (isset($step['on'])) {
            return $saved[$step['on']]->$method(...$args);
        }
        if ($method === '__construct') {
            return new $class(...$args);
        }
        return $class::$method(...$args);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('cases')]
    public function testBehavesAsSpecified(array $case): void
    {
        $names = self::names();
        $saved = [];
        $this->deprecations = [];
        foreach ($case['steps'] as $step) {
            $name = $names[$step['op']];
            $args = array_map(fn(array $a) => self::arg($a, $saved), $step['args']);
            $kind = array_key_first($step['expect']);
            $want = $step['expect'][$kind];
            if ($kind === 'error') {
                try {
                    $this->captureDeprecations(fn() => self::call($name, $step, $saved, $args));
                    $this->fail("{$step['op']} did not fail");
                } catch (Throwable $e) {
                    $this->assertInstanceOf(self::CATEGORY[$want], $e, "{$step['op']}: " . $e->getMessage());
                }
                continue;
            }
            $got = $this->captureDeprecations(fn() => self::call($name, $step, $saved, $args));
            match ($kind) {
                'ok' => null,
                'returns' => $this->assertSame($want, $got, $step['op']),
                'equals' => $this->assertSame(self::arg($want, $saved), $got, $step['op']),
                'not_equals' => $this->assertNotSame(self::arg($want, $saved), $got, $step['op']),
                'length' => $this->assertSame($want, strlen($got), $step['op']),
                default => throw new UnexpectedValueException("unknown expectation $kind"),
            };
            if (isset($step['save'])) {
                $saved[$step['save']] = $got;
            }
        }
        // Only the m=163 sign functions are deprecated among the spec names (T-334).
        $legacy = array_filter($case['steps'], fn(array $s) => str_starts_with($s['op'], 'sign.'));
        if ($legacy === []) {
            $this->assertSame([], $this->deprecations, $case['name']);
        }
    }
}
