<?php

declare(strict_types=1);

namespace Dflydev\Hawk\Tests\Unit;

use Dflydev\Hawk\Header\FieldValueParserException;
use Dflydev\Hawk\Header\Header;
use Dflydev\Hawk\Header\HeaderFactory;
use Dflydev\Hawk\Header\HeaderParser;
use Dflydev\Hawk\Header\NotHawkAuthorizationException;
use PHPUnit\Framework\TestCase;

class HeaderTest extends TestCase
{
    public function testFactoryBuildsFieldValueAndNormalisesAttributesToStrings(): void
    {
        $header = HeaderFactory::create('Authorization', ['id' => 'abc', 'ts' => 1368996800, 'mac' => 'xyz=']);

        $this->assertSame('Authorization', $header->fieldName());
        $this->assertSame('Hawk id="abc", ts="1368996800", mac="xyz="', $header->fieldValue());
        $this->assertSame('1368996800', $header->attribute('ts'));
    }

    public function testFactoryWithoutAttributesProducesBareScheme(): void
    {
        $this->assertSame('Hawk', HeaderFactory::create('WWW-Authenticate')->fieldValue());
    }

    public function testParserRoundTripsFactoryOutput(): void
    {
        $header = HeaderFactory::create('Authorization', ['id' => 'abc', 'ts' => 5, 'nonce' => 'n', 'mac' => 'm=']);

        $this->assertSame(
            ['id' => 'abc', 'ts' => '5', 'nonce' => 'n', 'mac' => 'm='],
            HeaderParser::parseFieldValue($header->fieldValue())
        );
    }

    public function testParserRejectsNonHawkValues(): void
    {
        $this->expectException(NotHawkAuthorizationException::class);

        HeaderParser::parseFieldValue('Basic dXNlcjpwYXNz');
    }

    public function testParserRejectsAttributesWithoutValue(): void
    {
        $this->expectException(FieldValueParserException::class);

        HeaderParser::parseFieldValue('Hawk id');
    }

    public function testParserRejectsBareScheme(): void
    {
        $this->expectException(FieldValueParserException::class);

        HeaderParser::parseFieldValue('Hawk');
    }

    public function testParserReportsAllMissingRequiredKeys(): void
    {
        $this->expectException(FieldValueParserException::class);
        $this->expectExceptionMessage('id, mac');

        HeaderParser::parseFieldValue('Hawk ts="1", nonce="n"', ['id', 'ts', 'mac']);
    }

    public function testParserAcceptsWhenRequiredKeysArePresent(): void
    {
        $this->assertSame(
            ['id' => 'a', 'ts' => '1'],
            HeaderParser::parseFieldValue('Hawk id="a", ts="1"', ['id', 'ts'])
        );
    }

    public function testCreateFromHeaderObjectOrStringPassesHeaderObjectsThrough(): void
    {
        $header = new Header('Authorization', 'Hawk id="a"', ['id' => 'a']);

        $this->assertSame($header, HeaderFactory::createFromHeaderObjectOrString('Authorization', $header));
    }

    public function testCreateFromHeaderObjectOrStringParsesStrings(): void
    {
        $header = HeaderFactory::createFromHeaderObjectOrString('Authorization', 'Hawk id="a", ts="1"');

        $this->assertSame('a', $header->attribute('id'));
        $this->assertSame('1', $header->attribute('ts'));
    }

    public function testAttributesCanBeFilteredByKey(): void
    {
        $header = new Header('X', 'Hawk', ['a' => '1', 'b' => '2', 'c' => '3']);

        $this->assertSame(['a' => '1', 'b' => '2', 'c' => '3'], $header->attributes());
        $this->assertSame(['a' => '1', 'c' => '3'], $header->attributes(['a', 'c', 'missing']));
        $this->assertNull($header->attribute('missing'));
    }
}
