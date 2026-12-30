<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Tests\Unit;

use Dflydev\Hawk\Crypto\Artifacts;
use PHPUnit\Framework\TestCase;

class ArtifactsTest extends TestCase
{
    public function testShouldReturnCorrectValuesForAllFields(): void
    {
        $artifacts = new Artifacts(
            'testmethod',
            'testhost',
            8080,
            'testresource',
            1368996800,
            'testnonce',
            'testext',
            'testpayload',
            'testcontenttype',
            'testhash',
            'testapp',
            'testdlg'
        );

        $this->assertSame('testmethod', $artifacts->method());
        $this->assertSame('testhost', $artifacts->host());
        $this->assertSame(8080, $artifacts->port());
        $this->assertSame('testresource', $artifacts->resource());
        $this->assertSame(1368996800, $artifacts->timestamp());
        $this->assertSame('testnonce', $artifacts->nonce());
        $this->assertSame('testext', $artifacts->ext());
        $this->assertSame('testpayload', $artifacts->payload());
        $this->assertSame('testcontenttype', $artifacts->contentType());
        $this->assertSame('testhash', $artifacts->hash());
        $this->assertSame('testapp', $artifacts->app());
        $this->assertSame('testdlg', $artifacts->dlg());
    }

    public function testOptionalFieldsDefaultToNull(): void
    {
        $artifacts = new Artifacts('GET', 'example.com', 443, '/', '1368996800', 'nonce');

        $this->assertSame('1368996800', $artifacts->timestamp(), 'timestamps are kept exactly as received');
        $this->assertNull($artifacts->ext());
        $this->assertNull($artifacts->payload());
        $this->assertNull($artifacts->contentType());
        $this->assertNull($artifacts->hash());
        $this->assertNull($artifacts->app());
        $this->assertNull($artifacts->dlg());
    }
}
