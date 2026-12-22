<?php

declare(strict_types=1);

namespace GouveaTech\Security\Tests\Support;

use Nyholm\Psr7\Response;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** Handler that records whether it was reached and returns 200 (or a configured response). */
final class RecordingHandler implements RequestHandlerInterface
{
    public int $calls = 0;

    public function __construct(private readonly ?ResponseInterface $response = null)
    {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        ++$this->calls;

        return $this->response ?? new Response(200, [], 'handled');
    }
}
