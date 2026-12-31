<?php

use PHPUnit\Framework\TestCase;

final class SampleTest extends TestCase
{
    public function testOne(): void
    {
        $this->assertSame(1, 1);
    }
}
