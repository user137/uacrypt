<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * randombytes - returns the requested length, two calls are not identical, and a size no buffer can
 * have is an ordinary error.
 */
final class RandombytesTest extends TestCase
{
    public function testReturnsTheRequestedLength(): void
    {
        $this->assertSame(32, strlen(dstu_core_randombytes_buf(32)));
    }

    public function testReturnsEmptyForAZeroLength(): void
    {
        $this->assertSame('', dstu_core_randombytes_buf(0));
    }

    public function testDoesNotReturnTheSameBytesTwice(): void
    {
        $this->assertNotSame(dstu_core_randombytes_buf(32), dstu_core_randombytes_buf(32));
    }

    public function testRefusesASizeNoBufferCanHave(): void
    {
        $this->expectException(ValueError::class);
        dstu_core_randombytes_buf(PHP_INT_MAX);
    }
}
